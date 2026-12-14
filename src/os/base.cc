/*
 +----------------------------------------------------------------------+
 | Swoole                                                               |
 +----------------------------------------------------------------------+
 | Copyright (c) 2012-2018 The Swoole Group                             |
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

#include "swoole_socket.h"
#include "swoole_async.h"
#include "swoole_signal.h"
#include "swoole_api.h"

#ifdef _WIN32
#include <bcrypt.h>
#include <limits>
#else
#include <pwd.h>
#include <grp.h>
#include <sys/stat.h>
#endif

#if defined(__linux__)
#include <sys/prctl.h>
#elif defined(__FreeBSD__)
#include <sys/procctl.h>
#endif

#if defined(__APPLE__) && defined(HAVE_CCRANDOMGENERATEBYTES)
#include <Availability.h>
#if (defined(__MAC_OS_X_VERSION_MIN_REQUIRED) && __MAC_OS_X_VERSION_MIN_REQUIRED >= 101000) ||                         \
    (defined(__IPHONE_OS_VERSION_MIN_REQUIRED) && __IPHONE_OS_VERSION_MIN_REQUIRED >= 80000)
#define OPENSSL_APPLE_CRYPTO_RANDOM 1
#include <CommonCrypto/CommonCryptoError.h>
#include <CommonCrypto/CommonRandom.h>
#endif
#endif

#include <thread>
#include <sstream>

static pid_t daemon_pid = 0;
static pid_t daemon_owner_pid = 0;

pid_t swoole_get_resource_owner_pid() {
    // Ordinary fork children inherit both values but have a different PID, even without the PID cache.
    const pid_t pid = swoole_get_pid();
    return pid == daemon_pid ? daemon_owner_pid : pid;
}

#ifndef _WIN32
static void inherit_daemon_owner(pid_t owner_pid) {
    daemon_pid = getpid();
    daemon_owner_pid = owner_pid;
    // A libc daemon() implementation may bypass pthread_atfork. Keep a disabled cache disabled.
    extern pid_t swoole_cached_pid;
    if (swoole_cached_pid != 0) {
        swoole_cached_pid = daemon_pid;
    }
}
#endif

#if __APPLE__
int swoole_daemon(int nochdir, int noclose) {
    pid_t pid;

    if (!nochdir && chdir("/") != 0) {
        swoole_sys_warning("chdir() failed");
        return -1;
    }

    if (!noclose) {
        int fd = open("/dev/null", O_RDWR);
        if (fd < 0) {
            swoole_sys_warning("open() failed");
            return -1;
        }

        if (dup2(fd, 0) < 0 || dup2(fd, 1) < 0 || dup2(fd, 2) < 0) {
            close(fd);
            swoole_sys_warning("dup2() failed");
            return -1;
        }

        close(fd);
    }

    const pid_t owner_pid = swoole_get_resource_owner_pid();
    pid = swoole_fork(SW_FORK_DAEMON);
    if (pid < 0) {
        swoole_sys_warning("fork() failed");
        return -1;
    }
    if (pid > 0) {
        _exit(0);
    }
    inherit_daemon_owner(owner_pid);
    if (setsid() < 0) {
        swoole_sys_warning("setsid() failed");
        return -1;
    }
    return 0;
}
#elif defined(_WIN32)
int swoole_daemon(int nochdir, int noclose) {
    // daemon() is not available on Windows
    swoole_warning("daemon() is not supported on Windows");
    errno = ENOSYS;
    return -1;
}
#else
int swoole_daemon(int nochdir, int noclose) {
    if (swoole_fork(SW_FORK_PRECHECK) < 0) {
        return -1;
    }
    const pid_t owner_pid = swoole_get_resource_owner_pid();
    auto rv = daemon(nochdir, noclose);
    if (rv == 0) {
    	/**
    	 * The daemon function forks the process multiple times, and the pid changes,
    	 * which can lead to PHP assertion failures.
    	 * After PHP 8.5, it is required that the process must call `refresh_memory_manager()` after forking,
    	 * but this does not seem to take into account the invocation of the daemon function.
    	 * If not modified, it will crash during shutdown, and users will think it is a bug in Swoole.
    	 */
        inherit_daemon_owner(owner_pid);
        if (swoole_isset_hook(SW_GLOBAL_HOOK_AFTER_FORK)) {
            swoole_call_hook(SW_GLOBAL_HOOK_AFTER_FORK, nullptr);
        }
    }
    return rv;
}
#endif

#if defined(HAVE_GETRANDOM)
#include <sys/random.h>
#elif !defined(_WIN32)
static ssize_t getrandom(void *buffer, size_t size, unsigned int __flags) {
#if defined(HAVE_CCRANDOMGENERATEBYTES)
    /*
     * arc4random_buf on macOS uses ccrng_generate internally from which
     * the potential error is silented to respect the portable arc4random_buf interface contract
     */
    if (CCRandomGenerateBytes(buffer, size) == kCCSuccess) {
        return size;
    }
    return -1;
#elif defined(HAVE_ARC4RANDOM)
    arc4random_buf(buffer, size);
    return size;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return -1;
    }

    size_t read_bytes;
    ssize_t n;
    for (read_bytes = 0; read_bytes < size; read_bytes += (size_t) n) {
        n = read(fd, (char *) buffer + read_bytes, size - read_bytes);
        if (n <= 0) {
            break;
        }
    }

    close(fd);

    return read_bytes;
#endif
}
#endif

#ifdef __ANDROID__
int pthread_getname_np(pthread_t thread, char *buf, size_t len) {
    sw_snprintf(buf, len, "thread-%lu", (unsigned long) thread);
    return 0;
}
#endif

size_t swoole_random_bytes(char *buf, size_t size) {
    size_t read_bytes = 0;

#ifdef _WIN32
    while (read_bytes < size) {
        const auto amount_to_read = static_cast<ULONG>(SW_MIN(size - read_bytes, std::numeric_limits<ULONG>::max()));
        NTSTATUS status = BCryptGenRandom(
            nullptr, reinterpret_cast<PUCHAR>(buf + read_bytes), amount_to_read, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!BCRYPT_SUCCESS(status)) {
            errno = EIO;
            break;
        }
        read_bytes += amount_to_read;
    }
#else
    while (read_bytes < size) {
        size_t amount_to_read = size - read_bytes;
        ssize_t n = getrandom(buf + read_bytes, amount_to_read, 0);
        if (n == -1) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            } else {
                break;
            }
        }
        read_bytes += (size_t) n;
    }
#endif

    return read_bytes;
}

bool swoole_is_root_user() {
#ifdef _WIN32
    return false;
#else
    return geteuid() == 0;
#endif
}

#ifndef _WIN32
template <typename Entry>
static std::string validate_isolation_account(const std::string &name,
                                              const char *option,
                                              int (*lookup)(const char *, Entry *, char *, size_t, Entry **)) {
    if (name.empty()) {
        return {};
    }
    if (name.find('\0') != std::string::npos) {
        return std::string(option) + " must not contain null bytes";
    }

    Entry entry;
    Entry *result = nullptr;
    std::vector<char> buffer(SW_BUFFER_SIZE_STD);
    int error;
    do {
        error = lookup(name.c_str(), &entry, buffer.data(), buffer.size(), &result);
        if (error == ERANGE) {
            buffer.resize(buffer.size() * 2);
        }
    } while (error == ERANGE);
    if (error != 0) {
        return std::string("cannot look up ") + option + " '" + name + "': " + swoole_strerror(error);
    }
    if (!result) {
        return std::string(option) + " '" + name + "' does not exist";
    }
    return {};
}

static std::string validate_isolation_chroot(const std::string &path) {
    if (path.empty()) {
        return {};
    }
    if (path.find('\0') != std::string::npos) {
        return "chroot must not contain null bytes";
    }
    struct stat info;
    if (stat(path.c_str(), &info) < 0) {
        const int error = errno;
        return "cannot access chroot '" + path + "': " + swoole_strerror(error);
    }
    if (!S_ISDIR(info.st_mode)) {
        return "chroot '" + path + "' is not a directory";
    }
    return {};
}
#endif

std::string swoole_validate_isolation(const std::string &group_name, const std::string &user, const std::string &root) {
#ifndef _WIN32
    auto error = validate_isolation_chroot(root);
    if (!error.empty()) {
        return error;
    }
    error = validate_isolation_account(user, "user", getpwnam_r);
    if (!error.empty()) {
        return error;
    }
    return validate_isolation_account(group_name, "group", getgrnam_r);
#else
    return {};
#endif
}

bool swoole_set_isolation(const std::string &group_name, const std::string &user, const std::string &root) {
    if (group_name.empty() && user.empty() && root.empty()) {
        return true;
    }
#ifndef _WIN32
    if (group_name.find('\0') != std::string::npos || user.find('\0') != std::string::npos ||
        root.find('\0') != std::string::npos) {
        swoole_error_log(SW_LOG_WARNING, EINVAL, "isolation settings must not contain null bytes");
        return false;
    }

    uid_t uid = 0;
    gid_t gid = 0;
    if (!user.empty()) {
        errno = 0;
        const auto *account = getpwnam(user.c_str());
        if (!account) {
            const int error = errno == 0 ? ENOENT : errno;
            swoole_error_log(SW_LOG_WARNING, error, "getpwnam('%s') failed: %s", user.c_str(), swoole_strerror(error));
            return false;
        }
        uid = account->pw_uid;
        gid = account->pw_gid;
    }
    if (!group_name.empty()) {
        errno = 0;
        const auto *group = getgrnam(group_name.c_str());
        if (!group) {
            const int error = errno == 0 ? ENOENT : errno;
            swoole_error_log(
                SW_LOG_WARNING, error, "getgrnam('%s') failed: %s", group_name.c_str(), swoole_strerror(error));
            return false;
        }
        gid = group->gr_gid;
    }

    // Resolve the target user's groups before chroot, or retain only the configured group for a group-only change.
    if (!user.empty()) {
        if (initgroups(user.c_str(), gid) < 0) {
            swoole_sys_warning("initgroups('%s', %u) failed", user.c_str(), static_cast<unsigned>(gid));
            return false;
        }
    } else if (!group_name.empty() && setgroups(1, &gid) < 0) {
        swoole_sys_warning("setgroups() failed");
        return false;
    }

    if (!root.empty()) {
        if (chroot(root.c_str()) < 0) {
            swoole_sys_warning("chroot('%s') failed", root.c_str());
            return false;
        }
        if (chdir("/") < 0) {
            swoole_sys_warning("chdir('/') failed after chroot('%s')", root.c_str());
            return false;
        }
    }
    if ((!user.empty() || !group_name.empty()) && setgid(gid) < 0) {
        swoole_sys_warning("setgid(%u) failed", static_cast<unsigned>(gid));
        return false;
    }
    if (!user.empty() && setuid(uid) < 0) {
        swoole_sys_warning("setuid(%u) failed", static_cast<unsigned>(uid));
        return false;
    }
    return true;
#else
    swoole_error_log(SW_LOG_WARNING, SW_ERROR_OPERATION_NOT_SUPPORT, "set_isolation is not supported on Windows");
    return false;
#endif
}

void swoole_set_process_death_signal(int signal) {
#if defined(__linux__)
    prctl(PR_SET_PDEATHSIG, signal);
#elif defined(__FreeBSD__)
    procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &signal);
#else
// no PDEATHSIG support on this platform
#endif
}

#ifdef HAVE_CPU_AFFINITY
#ifdef _WIN32
static DWORD_PTR swoole_cpu_set_to_mask(cpu_set_t *set) {
    return set->bits;
}

static void swoole_mask_to_cpu_set(DWORD_PTR mask, cpu_set_t *set) {
    set->bits = mask;
}

int swoole_set_cpu_affinity(cpu_set_t *set) {
    DWORD_PTR mask = swoole_cpu_set_to_mask(set);
    if (mask == 0 || !SetProcessAffinityMask(GetCurrentProcess(), mask)) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

int swoole_get_cpu_affinity(cpu_set_t *set) {
    DWORD_PTR process_mask = 0;
    DWORD_PTR system_mask = 0;
    if (!GetProcessAffinityMask(GetCurrentProcess(), &process_mask, &system_mask)) {
        errno = EINVAL;
        return -1;
    }
    swoole_mask_to_cpu_set(process_mask, set);
    return 0;
}

int swoole_thread_set_cpu_affinity(cpu_set_t *set) {
    DWORD_PTR mask = swoole_cpu_set_to_mask(set);
    if (mask == 0 || SetThreadAffinityMask(GetCurrentThread(), mask) == 0) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

int swoole_thread_get_cpu_affinity(cpu_set_t *set) {
    DWORD_PTR process_mask = 0;
    DWORD_PTR system_mask = 0;
    if (!GetProcessAffinityMask(GetCurrentProcess(), &process_mask, &system_mask)) {
        errno = EINVAL;
        return -1;
    }

    HANDLE thread = GetCurrentThread();
    DWORD_PTR current_mask = SetThreadAffinityMask(thread, process_mask);
    if (current_mask == 0 || SetThreadAffinityMask(thread, current_mask) == 0) {
        errno = EINVAL;
        return -1;
    }
    swoole_mask_to_cpu_set(current_mask, set);
    return 0;
}
#elif defined(__FreeBSD__)
int swoole_set_cpu_affinity(cpu_set_t *set) {
    return cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1, sizeof(*set), set);
}

int swoole_get_cpu_affinity(cpu_set_t *set) {
    return cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1, sizeof(*set), set);
}

int swoole_thread_set_cpu_affinity(cpu_set_t *set) {
    int retval = pthread_setaffinity_np(pthread_self(), sizeof(*set), set);
    if (retval != 0) {
        errno = retval;
        return -1;
    }
    return 0;
}

int swoole_thread_get_cpu_affinity(cpu_set_t *set) {
    int retval = pthread_getaffinity_np(pthread_self(), sizeof(*set), set);
    if (retval != 0) {
        errno = retval;
        return -1;
    }
    return 0;
}
#else
int swoole_set_cpu_affinity(cpu_set_t *set) {
    return sched_setaffinity(getpid(), sizeof(*set), set);
}

int swoole_get_cpu_affinity(cpu_set_t *set) {
    return sched_getaffinity(getpid(), sizeof(*set), set);
}

int swoole_thread_set_cpu_affinity(cpu_set_t *set) {
#ifdef __linux__
    int retval = pthread_setaffinity_np(pthread_self(), sizeof(*set), set);
    if (retval != 0) {
        errno = retval;
        return -1;
    }
    return 0;
#else
    errno = ENOTSUP;
    return -1;
#endif
}

int swoole_thread_get_cpu_affinity(cpu_set_t *set) {
#ifdef __linux__
    int retval = pthread_getaffinity_np(pthread_self(), sizeof(*set), set);
    if (retval != 0) {
        errno = retval;
        return -1;
    }
    return 0;
#else
    errno = ENOTSUP;
    return -1;
#endif
}
#endif
#endif

#if defined(__linux__)
#include <sys/syscall.h> /* syscall(SYS_gettid) */
#elif defined(__FreeBSD__)
#include <pthread_np.h> /* pthread_getthreadid_np() */
#elif defined(_AIX)
#include <sys/thread.h> /* thread_self() */
#elif defined(__NetBSD__)
#include <lwp.h> /* _lwp_self() */
#elif defined(__CYGWIN__)
#include <windows.h> /* GetCurrentThreadId() */
#endif

long swoole_thread_get_native_id() {
#ifdef __APPLE__
    uint64_t native_id;
    (void) pthread_threadid_np(NULL, &native_id);
#elif defined(__linux__)
    pid_t native_id = syscall(SYS_gettid);
#elif defined(__FreeBSD__)
    int native_id = pthread_getthreadid_np();
#elif defined(__OpenBSD__)
    pid_t native_id = getthrid();
#elif defined(_AIX)
    tid_t native_id = thread_self();
#elif defined(__NetBSD__)
    lwpid_t native_id = _lwp_self();
#elif defined(__CYGWIN__) || defined(WIN32)
    DWORD native_id = GetCurrentThreadId();
#endif
    return native_id;
}

static bool check_pthread_return_value(int rc) {
    if (rc == 0) {
        return true;
    } else {
        swoole_set_last_error(rc);
        return false;
    }
}

bool swoole_thread_set_name(const char *name) {
#if defined(__APPLE__)
    return check_pthread_return_value(pthread_setname_np(name));
#elif defined(_WIN32)
    wchar_t wname[256];
    if (!name || MultiByteToWideChar(CP_UTF8, 0, name, -1, wname, 256) == 0) {
        return false;
    }
    HRESULT hr = SetThreadDescription(GetCurrentThread(), wname);
    return SUCCEEDED(hr);
#else
    return check_pthread_return_value(pthread_setname_np(pthread_self(), name));
#endif
}

bool swoole_thread_get_name(char *buf, size_t len) {
    if (!buf || len == 0) {
        return false;
    }

#if defined(_WIN32)
    PWSTR wname = NULL;
    HRESULT hr = GetThreadDescription(GetCurrentThread(), &wname);
    if (SUCCEEDED(hr) && wname) {
        int ret = WideCharToMultiByte(CP_UTF8, 0, wname, -1, buf, (int) len, NULL, NULL);
        LocalFree(wname);
        return ret > 0;
    }
    if (wname) {
        LocalFree(wname);
    }
    return false;
#elif defined(__APPLE__)
    return check_pthread_return_value(pthread_getname_np(pthread_self(), buf, len));
#else
    return check_pthread_return_value(pthread_getname_np(pthread_self(), buf, len));
#endif
}

std::string swoole_thread_id_to_str(std::thread::id id) {
    std::stringstream ss;
    ss << id;
    return ss.str();
}

namespace swoole {
GethostbynameRequest::GethostbynameRequest(std::string _name, int _family) : name(std::move(_name)), family(_family) {}

GetaddrinfoRequest::GetaddrinfoRequest(
    std::string _hostname, int _family, int _socktype, int _protocol, std::string _service)
    : hostname(std::move(_hostname)), service(std::move(_service)) {
    family = _family;
    socktype = _socktype;
    protocol = _protocol;
    count = 0;
    error = 0;
}

namespace async {
void handler_gethostbyname(AsyncEvent *event) {
    auto req = dynamic_cast<GethostbynameRequest *>(event->data.get());
    event->retval = network::gethostbyname(req);
    if (event->retval < 0) {
        event->error = swoole_get_last_error();
    } else {
        event->error = 0;
    }
}

void handler_getaddrinfo(AsyncEvent *event) {
    auto req = dynamic_cast<GetaddrinfoRequest *>(event->data.get());
    event->retval = network::getaddrinfo(req);
    event->error = req->error;
}
}  // namespace async
}  // namespace swoole
