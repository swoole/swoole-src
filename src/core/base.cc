/*
 +----------------------------------------------------------------------+
 | Swoole                                                               |
 +----------------------------------------------------------------------+
 | This source file is subject to version 2.0 of the Apache license,    |
 | that is bundled with this package in the file LICENSE, and is        |
 | available through the world-wide-web at the following url:           |
 | http://www.apache.org/licenses/LICENSE-2.0.html                      |
 | If you did not receive a copy of the Apache2.0 license and are unable|
 | to obtain it through the world-wide-web, please send a note to       |
 | license@swoole.com so we can mail you a copy immediately.            |
 +----------------------------------------------------------------------+
 | Author: Tianfeng Han  <rango@swoole.com>                             |
 +----------------------------------------------------------------------+
 */

#include "swoole.h"

#include <algorithm>
#include <cstdarg>
#include <cassert>
#include <fcntl.h>

#include <sys/stat.h>
#ifndef _WIN32
#include <sys/resource.h>
#endif

#ifdef __MACH__
#include <sys/syslimits.h>
#endif

#include <list>
#include <set>
#include <chrono>
#include <random>

#include "swoole_string.h"
#include "swoole_signal.h"
#include "swoole_memory.h"
#include "swoole_protocol.h"
#include "swoole_util.h"
#include "swoole_async.h"
#include "swoole_coroutine_system.h"
#include "swoole_ssl.h"
#ifdef _WIN32
#include "swoole_iocp.h"
#endif

#include "swoole_api.h"
#include "swoole_coroutine_api.h"

using swoole::Logger;
using swoole::NameResolver;
using swoole::String;
using swoole::TaskId;
using swoole::coroutine::System;

swoole::Global SwooleG = {};
thread_local swoole::ThreadGlobal SwooleTG = {};
thread_local char sw_error[SW_ERROR_MSG_SIZE];
std::mutex sw_thread_lock;

// Refresh in the child of any fork(), including pcntl_fork(). If registration fails,
// leave the cache disabled so a child can never use its parent's PID.
pid_t swoole_cached_pid = []() -> pid_t {
#ifndef _WIN32
    if (pthread_atfork(nullptr, nullptr, [] { swoole_cached_pid = getpid(); }) != 0) {
        return 0;
    }
#endif
    return getpid();
}();

static void swoole_fatal_error_impl(int code, const char *format, ...);

swoole::Logger *sw_logger() {
    return SwooleG.logger;
}

void *sw_malloc(size_t size) {
    return SwooleG.std_allocator.malloc(size);
}

void sw_free(void *ptr) {
    return SwooleG.std_allocator.free(ptr);
}

void *sw_calloc(size_t nmemb, size_t size) {
    return SwooleG.std_allocator.calloc(nmemb, size);
}

void *sw_realloc(void *ptr, size_t size) {
    return SwooleG.std_allocator.realloc(ptr, size);
}

static void bug_report_message_init() {
    SwooleG.bug_report_message += "\n" + std::string(SWOOLE_BUG_REPORT) + "\n";

    utsname u;
    if (sw_uname(&u) != -1) {
        SwooleG.bug_report_message +=
            swoole::std_string::format("OS: %s %s %s %s\n", u.sysname, u.release, u.version, u.machine);
    }

#ifdef __VERSION__
    SwooleG.bug_report_message += swoole::std_string::format("GCC_VERSION: %s\n", __VERSION__);
#endif

    SwooleG.bug_report_message += swoole_ssl_get_version_message();
}

void swoole_init() {
    if (SwooleG.init) {
        return;
    }

    SwooleG = {};
    sw_memset_zero(sw_error, SW_ERROR_MSG_SIZE);

    SwooleG.running = 1;
    SwooleG.init = 1;
    SwooleG.enable_coroutine = 1;
    SwooleG.std_allocator = {malloc, calloc, realloc, free};
    SwooleG.stdout_ = stdout;
    SwooleG.fatal_error = swoole_fatal_error_impl;
    swoole_init_cpu_num();
    SwooleG.pagesize = sw_getpagesize();
    SwooleG.max_file_content = SW_MAX_FILE_CONTENT;

    // DNS options
    SwooleG.dns_tries = 1;
    SwooleG.dns_resolvconf_path = SW_DNS_RESOLV_CONF;

    // get system uname
    sw_uname(&SwooleG.uname);
    // random seed
#ifdef _WIN32
    srand((unsigned int) time(nullptr));
#else
    srandom(time(nullptr));
#endif

    if (!SwooleG.logger) {
        SwooleG.logger = new Logger();
    }

    swoole_thread_init(true);

#ifdef SW_DEBUG
    sw_logger()->set_level(0);
    SwooleG.trace_flags = 0x7fffffff;
#else
    sw_logger()->set_level(SW_LOG_INFO);
#endif

    // init global shared memory
    SwooleG.memory_pool = new swoole::GlobalMemory(SW_GLOBAL_MEMORY_PAGESIZE, true);
    static_assert(ATOMIC_LONG_LOCK_FREE == 2, "shared task IDs require lock-free atomic long operations");
    void *task_id_memory = SwooleG.memory_pool->alloc(sizeof(std::atomic<TaskId>));
    if (sw_unlikely(task_id_memory == nullptr)) {
        throw std::bad_alloc();
    }
    SwooleG.task_id_counter = new (task_id_memory) std::atomic<TaskId>(0);
#if !defined(HAVE_FUTEX) && !defined(_WIN32)
    sw_atomic_wait_init();
#endif
    SwooleG.max_sockets = SW_MAX_SOCKETS_DEFAULT;
    rlimit rlmt;
    if (sw_getrlimit(RLIMIT_NOFILE, &rlmt) < 0) {
        swoole_sys_warning("getrlimit() failed");
    } else {
        // rlim_cur may be RLIM_INFINITY or exceed 32 bits, so compare as 64-bit before narrowing.
        SwooleG.max_sockets = static_cast<uint32_t>(SW_MIN(static_cast<uint64_t>(rlmt.rlim_cur), SW_SESSION_LIST_SIZE));
    }

#ifdef _WIN32
    SwooleG.task_tmpfile = SW_TASK_TMP_DIR "\\" SW_TASK_TMP_FILE;
#else
    SwooleG.task_tmpfile = SW_TASK_TMP_DIR "/" SW_TASK_TMP_FILE;
#endif

    // init signalfd
#ifdef HAVE_SIGNALFD
    swoole_signalfd_init();
    SwooleG.enable_signalfd = 1;
#endif

    // init bug report message
    bug_report_message_init();
}

SW_EXTERN_C_BEGIN

SW_API void swoole_add_hook(enum swGlobalHookType type, swHookFunc func, int push_back) {
    assert(type <= SW_GLOBAL_HOOK_END);
    swoole::hook_add(SwooleG.hooks, type, func, push_back);
}

SW_API void swoole_call_hook(enum swGlobalHookType type, void *arg) {
    assert(type <= SW_GLOBAL_HOOK_END);
    swoole::hook_call(SwooleG.hooks, type, arg);
}

SW_API bool swoole_isset_hook(enum swGlobalHookType type) {
    assert(type <= SW_GLOBAL_HOOK_END);
    return SwooleG.hooks[type] != nullptr;
}

SW_API const char *swoole_version(void) {
    return SWOOLE_VERSION;
}

SW_API int swoole_version_id(void) {
    return SWOOLE_VERSION_ID;
}

SW_API int swoole_api_version_id(void) {
    return SWOOLE_API_VERSION_ID;
}

SW_EXTERN_C_END

void swoole_clean() {
    SW_LOOP_N(SW_MAX_HOOK_TYPE) {
        if (SwooleG.hooks[i]) {
            auto hooks = static_cast<std::list<swoole::Callback> *>(SwooleG.hooks[i]);
            delete hooks;
        }
    }

    swoole_signal_clear();
    swoole_thread_clean(true);

    if (SwooleG.logger) {
        SwooleG.logger->close();
    }
    delete SwooleG.logger;
    delete SwooleG.memory_pool;
    SwooleG = {};
}

SW_API void swoole_set_log_level(int level) {
    if (sw_logger()) {
        sw_logger()->set_level(level);
    }
}

SW_API void swoole_set_stdout_stream(FILE *fp) {
    SwooleG.stdout_ = fp;
}

SW_API FILE *swoole_get_stdout_stream() {
    return SwooleG.stdout_;
}

SW_API int swoole_get_log_level() {
    if (sw_logger()) {
        return sw_logger()->get_level();
    } else {
        return SW_LOG_NONE;
    }
}

SW_API void swoole_set_log_file(const char *file) {
    if (sw_logger()) {
        sw_logger()->open(file);
    }
}

SW_API void swoole_set_trace_flags(int64_t flags) {
    SwooleG.trace_flags = flags;
}

SW_API void swoole_set_print_backtrace_on_error(bool enable) {
    SwooleG.print_backtrace_on_error = enable;
}

bool swoole_set_task_tmpdir(const std::string &dir) {
    std::unique_lock<std::mutex> _lock(sw_thread_lock);

    if (dir.find('\0') != std::string::npos) {
        swoole_warning("task tmp_dir must not contain null bytes");
        return false;
    }

#ifdef _WIN32
    // On Windows, an absolute path can be:
    // 1. Drive letter path: "C:\..." or "C:/..."
    // 2. UNC path: "\\server\share\..."
    bool is_absolute = false;
    if (dir.length() >= 2 && ((dir[0] >= 'A' && dir[0] <= 'Z') || (dir[0] >= 'a' && dir[0] <= 'z')) && dir[1] == ':') {
        is_absolute = true;
    } else if (dir.length() >= 2 && dir[0] == '\\' && dir[1] == '\\') {
        is_absolute = true;
    }
    if (!is_absolute) {
        swoole_warning("wrong absolute path '%s'", dir.c_str());
        return false;
    }
#else
    if (dir.empty() || dir[0] != '/') {
        swoole_warning("wrong absolute path '%s'", dir.c_str());
        return false;
    }
#endif

#ifdef _WIN32
    std::string tmpfile = dir + "\\" SW_TASK_TMP_FILE;
#else
    std::string tmpfile = dir + "/" SW_TASK_TMP_FILE;
#endif

    // Validate the complete template before filesystem side effects or publishing global state.
    if (tmpfile.length() >= SW_TASK_TMP_PATH_SIZE) {
        swoole_warning("task tmp_dir is too large, the max size is '%d'", SW_TASK_TMP_PATH_SIZE - 1);
        return false;
    }

    struct stat info;
    if (stat(dir.c_str(), &info) < 0) {
        if (errno != ENOENT || !swoole_mkdir_recursive(dir) || stat(dir.c_str(), &info) < 0) {
            swoole_warning("create task tmp dir('%s') failed", dir.c_str());
            return false;
        }
    }
    if (!S_ISDIR(info.st_mode)) {
        swoole_warning("task tmp dir('%s') is not a directory", dir.c_str());
        return false;
    }
    if (sw_access(dir.c_str(), W_OK | X_OK) < 0) {
        swoole_warning("task tmp dir('%s') is not writable or searchable", dir.c_str());
        return false;
    }

    SwooleG.task_tmpfile = std::move(tmpfile);
    return true;
}

std::string swoole_get_task_tmpdir() {
    std::unique_lock<std::mutex> _lock(sw_thread_lock);
    return SwooleG.task_tmpfile;
}

#ifndef _WIN32
pid_t swoole_fork_exec(const std::function<void(void)> &fn) {
    pid_t pid = swoole_fork(0);
    switch (pid) {
    case -1:
        return -1;
    case 0:
        try {
            fn();
        } catch (const swoole::ProcessExitException &) {
            // A worker inherits the manager's wrapper after fork. Preserve the binding's
            // controlled unwind so its outer VM entry point can finish shutdown.
            throw;
        } catch (const std::exception &e) {
            // Never let the child unwind into the parent's code path.
            swoole_warning("uncaught exception in the forked child: %s", e.what());
            _exit(1);
        } catch (...) {
            swoole_warning("uncaught exception in the forked child");
            _exit(1);
        }
        // Run bindings' loop-return handling before the native fallback; exit() itself stays VM-agnostic.
        swoole_call_hook(SW_GLOBAL_HOOK_BEFORE_CHILD_PROCESS_EXIT, nullptr);
        exit(0);
    default:
        break;
    }
    return pid;
}

pid_t swoole_fork(int flags) {
    const bool precheck = flags & SW_FORK_PRECHECK;
    const bool will_exec = flags & SW_FORK_EXEC;
    if (!will_exec && swoole_coroutine_is_in()) {
        swoole_fatal_error(SW_ERROR_OPERATION_NOT_SUPPORT, "must be forked outside the coroutine");
        return -1;
    }

    pid_t pid = 0;
    while (true) {
        if (will_exec) {
            if (!precheck) {
                pid = fork();
            }
        } else if (!swoole::async::fork_without_pool(precheck ? nullptr : &pid)) {
            swoole_fatal_error(SW_ERROR_OPERATION_NOT_SUPPORT, "can not fork after using async-threads");
            return -1;
        }
        if (precheck) {
            return 0;
        }
        if (pid < 0) {
            swoole_sys_warning("fork() failed");
            // Deferred signal handlers may reap exited children and release the resources fork() needs.
            swoole_signal_dispatch();
            sleep(1);
        } else {
            break;
        }
    }

    if (pid == 0) {
        if (flags & SW_FORK_DAEMON) {
            return pid;
        }
        /**
         * [!!!] All timers and event loops must be cleaned up after fork
         */
        if (swoole_timer_is_available()) {
            swoole_timer_free();
        }
        if (!(flags & SW_FORK_EXEC)) {
            /**
             * Do not release the allocated memory pages.
             * The global memory will be returned to the OS upon process termination.
             */
            SwooleG.memory_pool = new swoole::GlobalMemory(SW_GLOBAL_MEMORY_PAGESIZE, true);
            // reopen log file
            sw_logger()->reopen();
            // reset eventLoop
            if (swoole_event_is_available()) {
                swoole_event_free();
                swoole_trace_log(SW_TRACE_REACTOR, "reactor has been destroyed");
            }
        } else {
            sw_logger()->close();
        }
        swoole_signal_clear();
        if (!will_exec) {
            System::clear_signal_waiters_after_fork();
        }
        if (swoole_isset_hook(SW_GLOBAL_HOOK_AFTER_FORK)) {
            swoole_call_hook(SW_GLOBAL_HOOK_AFTER_FORK, nullptr);
        }
    }

    return pid;
}
#endif  // _WIN32

bool swoole_is_main_thread() {
    return SwooleTG.main_thread;
}

void swoole_thread_init(bool main_thread) {
    if (!SwooleTG.buffer_stack) {
        SwooleTG.buffer_stack = new String(SW_STACK_BUFFER_SIZE);
    }
    if (!main_thread) {
        swoole_signal_block_all();
    }
    SwooleTG.main_thread = main_thread;
}

void swoole_thread_clean(bool main_thread) {
    SwooleTG.name_resolvers.clear();
    if (SwooleTG.timer) {
        swoole_timer_free();
    }
    if (SwooleTG.reactor) {
        swoole_event_free();
    }
#ifdef _WIN32
    if (SwooleTG.iocp) {
        swoole::Iocp::shutdown();
    }
#endif
    if (SwooleTG.buffer_stack) {
        delete SwooleTG.buffer_stack;
        SwooleTG.buffer_stack = nullptr;
    }
}

void swoole_dump_ascii(const char *data, size_t size) {
    for (size_t i = 0; i < size; i++) {
        printf("%u ", (unsigned) data[i]);
    }
    printf("\n");
}

void swoole_dump_bin(const uchar *data, char type, size_t size) {
    int type_size = swoole_type_size(type);
    if (type_size <= 0) {
        return;
    }
    int n = size / type_size;
    for (int i = 0; i < n; i++) {
        printf("%ld,", (long) swoole_unpack(type, data + type_size * i));
    }
    printf("\n");
}

void swoole_dump_hex(const uchar *data, size_t outlen) {
    for (size_t i = 0; i < outlen; ++i) {
        if ((i & 0x0fu) == 0) {
            printf("%08zX: ", i);
        }
        printf("%02X ", data[i]);
        if (((i + 1) & 0x0fu) == 0) {
            printf("\n");
        }
    }
    printf("\n");
}

/**
 * Recursive directory creation
 */
// Another process may create the directory between the access() check and mkdir().
static bool is_directory(const char *path) {
    struct stat info;
    return stat(path, &info) == 0 && S_ISDIR(info.st_mode);
}

bool swoole_mkdir_recursive(const std::string &dir) {
    char tmp[PATH_MAX];
    size_t len = dir.length();

    if (len == 0) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_INVALID_PARAMS, "mkdir() failed. Path is empty");
        return false;
    }

#ifdef _WIN32
    const bool need_separator = dir[len - 1] != '/' && dir[len - 1] != '\\';
#else
    const bool need_separator = dir[len - 1] != '/';
#endif

    // PATH_MAX limit includes the trailing null character and the separator appended below
    if (len + (need_separator ? 2 : 1) > PATH_MAX) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_NAME_TOO_LONG,
                         "mkdir() failed. Path exceeds the limit of %d characters",
                         PATH_MAX - (need_separator ? 2 : 1));
        return false;
    }
    swoole_strlcpy(tmp, dir.c_str(), PATH_MAX);

    if (need_separator) {
#ifdef _WIN32
        strcat(tmp, "\\");
#else
        strcat(tmp, "/");
#endif
    }

    len = strlen(tmp);
    for (size_t i = 1; i < len; i++) {
#ifdef _WIN32
        if (tmp[i] == '/' || tmp[i] == '\\') {
#else
        if (tmp[i] == '/') {
#endif
            tmp[i] = 0;
            if (sw_access(tmp, R_OK) != 0) {
#ifdef _WIN32
                if (mkdir(tmp) == -1 && !(errno == EEXIST && is_directory(tmp))) {
#else
                if (mkdir(tmp, 0755) == -1 && !(errno == EEXIST && is_directory(tmp))) {
#endif
                    swoole_sys_warning("mkdir('%s') failed", tmp);
                    return false;
                }
            }
#ifdef _WIN32
            tmp[i] = '\\';
#else
            tmp[i] = '/';
#endif
        }
    }

    return true;
}

int swoole_type_size(char type) {
    switch (type) {
    case 'c':
    case 'C':
        return 1;
    case 's':
    case 'S':
    case 'n':
    case 'v':
        return 2;
    case 'l':
    case 'L':
    case 'N':
    case 'V':
        return 4;
    case 'q':
    case 'Q':
    case 'J':
    case 'P':
        return 8;
    default:
        return 0;
    }
}

std::unique_ptr<char[]> swoole_dec2hex(uint64_t value, unsigned base) {
    char buf[sizeof(value) * 8];
    const size_t length = swoole_dec2hex(value, base, buf, sizeof(buf));
    if (length == 0) {
        return nullptr;
    }
    auto result = std::make_unique<char[]>(length + 1);
    memcpy(result.get(), buf + sizeof(buf) - length, length);
    return result;
}

ulong_t swoole_hex2dec(const char *hex, size_t *parsed_bytes) {
    size_t value = 0;
    *parsed_bytes = 0;
    const char *p = hex;

    if (strncasecmp(hex, "0x", 2) == 0) {
        p += 2;
    }

    while (true) {
        char c = *p;
        if ((c >= '0') && (c <= '9')) {
            value = value * 16 + (c - '0');
        } else {
            c = toupper(c);
            if ((c >= 'A') && (c <= 'Z')) {
                value = value * 16 + (c - 'A') + 10;
            } else {
                break;
            }
        }
        p++;
    }
    *parsed_bytes = p - hex;
    return value;
}

#ifndef RAND_MAX
#define RAND_MAX 2147483647
#endif

int swoole_system_random(int min, int max) {
    assert(max > min);

    // 64-bit arithmetic: the range of (INT_MIN, INT_MAX) does not fit in 32 bits.
    const uint64_t range = (uint64_t) ((int64_t) max - (int64_t) min) + 1;
    // rejection sampling to avoid modulo bias
    const uint64_t limit = UINT64_MAX - UINT64_MAX % range;
    uint64_t random_value;
    do {
        if (swoole_random_bytes((char *) &random_value, sizeof(random_value)) != sizeof(random_value)) {
            swoole_sys_warning("getrandom() failed, fall back to the pseudo random generator");
            return swoole_rand(min, max);
        }
    } while (random_value >= limit);

    return (int) (min + (int64_t) (random_value % range));
}

void swoole_redirect_stdout(int new_fd) {
    if (dup2(new_fd, STDOUT_FILENO) < 0) {
        swoole_sys_warning("dup2(STDOUT_FILENO) failed");
    }
    if (dup2(new_fd, STDERR_FILENO) < 0) {
        swoole_sys_warning("dup2(STDERR_FILENO) failed");
    }
}

void swoole_redirect_stdout(const char *file) {
    auto fd = open(file, O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (fd >= 0) {
        swoole_redirect_stdout(fd);
        close(fd);
    } else {
        swoole_sys_warning("open('%s') failed", file);
    }
}

int swoole_version_compare(const char *version1, const char *version2) {
    int result = 0;

    while (result == 0) {
        char *tail1;
        char *tail2;

        unsigned long ver1 = strtoul(version1, &tail1, 10);
        unsigned long ver2 = strtoul(version2, &tail2, 10);

        if (ver1 < ver2) {
            result = -1;
        } else if (ver1 > ver2) {
            result = +1;
        } else {
            version1 = tail1;
            version2 = tail2;
            if (*version1 == '\0' && *version2 == '\0') {
                break;
            } else if (*version1 == '\0') {
                result = -1;
            } else if (*version2 == '\0') {
                result = +1;
            } else {
                version1++;
                version2++;
            }
        }
    }
    return result;
}

/**
 * Maximum common divisor
 */
uint32_t swoole_common_divisor(uint32_t u, uint32_t v) {
    assert(u > 0);
    assert(v > 0);
    while (v != 0) {
        uint32_t t = u % v;
        u = v;
        v = t;
    }
    return u;
}

/**
 * The least common multiple
 */
uint32_t swoole_common_multiple(uint32_t u, uint32_t v) {
    assert(u > 0);
    assert(v > 0);

    uint32_t m_cup = u;
    uint32_t n_cup = v;
    int res = m_cup % n_cup;

    while (res != 0) {
        m_cup = n_cup;
        n_cup = res;
        res = m_cup % n_cup;
    }
    return u * v / n_cup;
}

size_t sw_snprintf(char *buf, size_t size, const char *format, ...) {
    va_list args;
    va_start(args, format);
    int retval = vsnprintf(buf, size, format, args);
    va_end(args);

    if (size == 0) {
        return retval;
    } else if (sw_unlikely(retval < 0)) {
        retval = 0;
        buf[0] = '\0';
    } else if (sw_unlikely(retval >= (int) size)) {
        retval = size - 1;
        buf[retval] = '\0';
    }
    return retval;
}

size_t sw_vsnprintf(char *buf, size_t size, const char *format, va_list args) {
    int retval = vsnprintf(buf, size, format, args);
    if (sw_unlikely(retval < 0)) {
        retval = 0;
        buf[0] = '\0';
    } else if (sw_unlikely(retval >= (int) size)) {
        retval = size - 1;
        buf[retval] = '\0';
    }
    return retval;
}

int sw_printf(const char *format, ...) {
    va_list args;
    va_start(args, format);
    int retval = vfprintf(SwooleG.stdout_, format, args);
    va_end(args);
    return retval;
}

bool sw_wait_for(const std::function<bool(void)> &fn, int timeout_ms) {
    using namespace std::chrono;
    constexpr auto min_delay = duration_cast<microseconds>(duration<double>(SW_FILE_LOCK_DEFAULT_SECOND));
    constexpr auto max_delay = duration_cast<microseconds>(duration<double>(SW_FILE_LOCK_MAX_SECOND));
    const auto deadline =
        timeout_ms < 0 ? steady_clock::time_point::max() : steady_clock::now() + milliseconds(timeout_ms);
    auto delay = min_delay;
    // Retry after every sleep, including the one that reaches the deadline.
    while (!fn()) {
        const auto now = steady_clock::now();
        if (now >= deadline) {
            return false;
        }
        const auto remaining = duration_cast<microseconds>(deadline - now);
        sw_usleep(static_cast<unsigned int>(std::min(delay, remaining).count()));
        delay = delay >= max_delay ? min_delay : std::min(delay * 2, max_delay);
    }
    return true;
}

int swoole_itoa(char *buf, long value) {
    long i = 0, j;

    long sign_mask = value >> (sizeof(long) * 8 - 1);
    unsigned long nn = (value + sign_mask) ^ sign_mask;
    do {
        buf[i++] = nn % 10 + '0';
    } while (nn /= 10);

    buf[i] = '-';
    i += sign_mask & 1;
    buf[i] = '\0';

    int s_len = i;

    for (i = 0, j = s_len - 1; i < j; ++i, --j) {
        char swap = buf[i];
        buf[i] = buf[j];
        buf[j] = swap;
    }
    buf[s_len] = 0;
    return s_len;
}

#ifndef _WIN32
int swoole_shell_exec(const char *command, pid_t *pid, bool get_error_stream) {
    pid_t child_pid;
    int fds[2];
    if (pipe(fds) < 0) {
        return SW_ERR;
    }

    if ((child_pid = fork()) == -1) {
        swoole_sys_warning("fork() failed");
        close(fds[0]);
        close(fds[1]);
        return SW_ERR;
    }

    if (child_pid == 0) {
        close(fds[SW_PIPE_READ]);

        if (get_error_stream) {
            if (fds[SW_PIPE_WRITE] == fileno(stdout)) {
                dup2(fds[SW_PIPE_WRITE], fileno(stderr));
            } else if (fds[SW_PIPE_WRITE] == fileno(stderr)) {
                dup2(fds[SW_PIPE_WRITE], fileno(stdout));
            } else {
                dup2(fds[SW_PIPE_WRITE], fileno(stdout));
                dup2(fds[SW_PIPE_WRITE], fileno(stderr));
                close(fds[SW_PIPE_WRITE]);
            }
        } else {
            if (fds[SW_PIPE_WRITE] != fileno(stdout)) {
                dup2(fds[SW_PIPE_WRITE], fileno(stdout));
                close(fds[SW_PIPE_WRITE]);
            }
        }

        execl("/bin/sh", "sh", "-c", command, nullptr);
        exit(127);
    } else {
        *pid = child_pid;
        close(fds[SW_PIPE_WRITE]);
    }
    return fds[SW_PIPE_READ];
}
#else
int swoole_shell_exec(const char *command, pid_t *pid, bool get_error_stream) {
    // Windows implementation using _popen
    (void) get_error_stream;
    if (!command || !pid) {
        return SW_ERR;
    }
    FILE *fp = _popen(command, "r");
    if (!fp) {
        return SW_ERR;
    }
    *pid = (pid_t) _getpid();  // approximate; Windows doesn't have fork
    return fileno(fp);
}
#endif

char *swoole_string_format(size_t n, const char *format, ...) {
    char *buf = (char *) sw_malloc(n);
    if (!buf) {
        return nullptr;
    }

    va_list ap;
    va_start(ap, format);
    int ret = vsnprintf(buf, n, format, ap);
    va_end(ap);
    if (ret >= 0) {
        return buf;
    }
    sw_free(buf);
    return nullptr;
}

static constexpr char characters[] = {
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U',
    'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p',
    'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
};

void swoole_random_string(char *buf, size_t len) {
    size_t i = 0;
    for (; i < len; i++) {
        buf[i] = characters[swoole_rand(0, sizeof(characters) - 1)];
    }
    buf[i] = '\0';
}

void swoole_random_string(std::string &str, size_t len) {
    size_t i = 0;
    for (; i < len; i++) {
        str.append(1, characters[swoole_rand(0, sizeof(characters) - 1)]);
    }
}

uint64_t swoole_random_int() {
    static thread_local std::random_device rd;
    static thread_local std::mt19937_64 gen(rd());
    static thread_local std::uniform_int_distribution<uint64_t> dis;
    std::uniform_int_distribution<uint64_t>::param_type params(0, UINT64_MAX);
    return dis(gen, params);
}

int swoole_rand(int min, int max) {
    static thread_local std::random_device rd;
    static thread_local std::mt19937 gen(rd());
    static thread_local std::uniform_int_distribution<int> dis;
    std::uniform_int_distribution<int>::param_type params(min, max);
    return dis(gen, params);
}

int swoole_rand() {
    return swoole_rand(0, INT_MAX);
}

bool swoole_get_env(const char *name, int *value) {
    const char *e = getenv(name);
    if (!e) {
        return false;
    }
    char *end = nullptr;
    errno = 0;
    const long v = strtol(e, &end, 10);
    if (end == e || *end != '\0' || errno == ERANGE || v < INT_MIN || v > INT_MAX) {
        return false;
    }
    *value = static_cast<int>(v);
    return true;
}

int swoole_get_systemd_listen_fds() {
    int pid = 0;
    if (!swoole_get_env("LISTEN_PID", &pid) || pid <= 0 || getpid() != pid) {
        return -1;
    }

    int count = 0;
    if (!getenv("LISTEN_FDS")) {
        return -1;
    }
    if (!swoole_get_env("LISTEN_FDS", &count) || count < 0) {
        swoole_warning("invalid LISTEN_FDS");
        return -1;
    }
    if (count >= SW_MAX_LISTEN_PORT) {
        swoole_error_log(SW_LOG_ERROR, SW_ERROR_SERVER_TOO_MANY_LISTEN_PORT, "LISTEN_FDS is too big");
        return -1;
    }
    return count;
}

#ifdef HAVE_BOOST_STACKTRACE
#include <boost/stacktrace.hpp>
#include <iostream>
void swoole_print_backtrace() {
    std::cout << boost::stacktrace::stacktrace();
}
#elif defined(HAVE_EXECINFO) && !defined(__ANDROID__)
#include <execinfo.h>
void swoole_print_backtrace() {
    int size = 16;
    void *array[16];
    int stack_num = backtrace(array, size);
    char **stacktrace = backtrace_symbols(array, stack_num);
    int i;

    for (i = 0; i < stack_num; ++i) {
        printf("%s\n", stacktrace[i]);
    }
    free(stacktrace);
}
#else
void swoole_print_backtrace() {}
#endif

void swoole_print_backtrace_on_error() {
    if (SwooleG.print_backtrace_on_error) {
        swoole_print_backtrace();
        if (SwooleG.print_backtrace) {
            SwooleG.print_backtrace();
        }
    }
}

static void swoole_fatal_error_impl(int code, const char *format, ...) {
    size_t retval = 0;
    va_list args;

    retval += sw_snprintf(sw_error, SW_ERROR_MSG_SIZE, "(ERROR %d): ", code);
    va_start(args, format);
    retval += sw_vsnprintf(sw_error + retval, SW_ERROR_MSG_SIZE - retval, format, args);
    va_end(args);
    sw_logger()->put(SW_LOG_ERROR, sw_error, retval);
    swoole_exit(1);
}

void swoole_exit(int _status) {
#ifdef SW_THREAD
    /**
     * If multiple threads call exit simultaneously, it can result in a crash.
     * Implementing locking mechanisms can prevent concurrent calls to exit.
     */
    std::unique_lock<std::mutex> _lock(sw_thread_lock);
#endif
    exit(_status);
}

namespace swoole {
//-------------------------------------------------------------------------------
size_t DataHead::dump(char *_buf, size_t _len) {
    return sw_snprintf(_buf,
                       _len,
                       "DataHead[%p]\n"
                       "{\n"
                       "    long fd = %ld;\n"
                       "    uint64_t msg_id = %" PRIu64 ";\n"
                       "    uint32_t len = %d;\n"
                       "    int16_t reactor_id = %d;\n"
                       "    uint8_t type = %d;\n"
                       "    uint8_t flags = %d;\n"
                       "    uint16_t server_fd = %d;\n"
                       "    uint16_t ext_flags = %d;\n"
                       "    double time = %f;\n"
                       "}\n",
                       this,
                       fd,
                       msg_id,
                       len,
                       reactor_id,
                       type,
                       flags,
                       server_fd,
                       ext_flags,
                       time);
}

void DataHead::print() {
    sw_tg_buffer()->length = dump(sw_tg_buffer()->str, sw_tg_buffer()->size);
    printf("%.*s", (int) sw_tg_buffer()->length, sw_tg_buffer()->str);
}

std::string dirname(const std::string &file) {
    size_t index = file.find_last_of('/');
    if (index == std::string::npos) {
        return {};
    } else if (index == 0) {
        return "/";
    }
    return file.substr(0, index);
}

void hook_add(void **hooks, int type, const Callback &func, int push_back) {
    if (hooks[type] == nullptr) {
        hooks[type] = new std::list<Callback>;
    }

    auto *l = static_cast<std::list<Callback> *>(hooks[type]);
    if (push_back) {
        l->push_back(func);
    } else {
        l->push_front(func);
    }
}

void hook_call(void **hooks, int type, void *arg) {
    if (hooks[type] == nullptr) {
        return;
    }
    const auto *l = static_cast<std::list<Callback> *>(hooks[type]);
    for (auto &i : *l) {
        i(arg);
    }
}

/**
 * return the first file of the intersection, in order of vec1
 */
std::string intersection(const std::vector<std::string> &vec1, std::set<std::string> &vec2) {
    for (const auto &vec1_item : vec1) {
        if (vec2.find(vec1_item) != vec2.end()) {
            return vec1_item;
        }
    }

    return "";
}

double microtime() {
    using namespace std::chrono;
    return duration_cast<duration<double>>(system_clock::now().time_since_epoch()).count();
}
};  // namespace swoole
