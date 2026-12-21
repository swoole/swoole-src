/*
  +----------------------------------------------------------------------+
  | Swoole                                                               |
  +----------------------------------------------------------------------+
  | This source file is subject to version 2.0 of the Apache license,    |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | http://www.apache.org/licenses/LICENSE-2.0.html                      |
  +----------------------------------------------------------------------+
  | Author: Tianfeng Han  <rango@swoole.com>                             |
  +----------------------------------------------------------------------+
*/

#ifdef _WIN32

#include "swoole.h"
#include "swoole_coroutine_system.h"
#include "swoole_signal.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <mutex>
#include <sstream>
#include <unordered_map>

using swoole::coroutine::System;

// ============================================================================
// WSA initialization
// ============================================================================

static WSADATA wsa_data;
static bool wsa_initialized = false;

void sw_wsastartup() {
    if (!wsa_initialized) {
        WSAStartup(MAKEWORD(2, 2), &wsa_data);
        wsa_initialized = true;
    }
}

void sw_wsacleanup() {
    if (wsa_initialized) {
        WSACleanup();
        wsa_initialized = false;
    }
}

int sw_getpagesize() {
    SYSTEM_INFO info;
    GetNativeSystemInfo(&info);
    return static_cast<int>(info.dwPageSize);
}

// ============================================================================
// uname() - get system name information
// ============================================================================

int sw_uname(struct utsname *buf) {
    if (!buf) {
        errno = EFAULT;
        return -1;
    }

    // Get computer name
    DWORD size = SW_UTSNAME_LENGTH;
    if (!GetComputerNameA(buf->nodename, &size)) {
        strncpy(buf->nodename, "unknown", SW_UTSNAME_LENGTH - 1);
    }

    // Get Windows version info
    OSVERSIONINFOEXW osvi;
    ZeroMemory(&osvi, sizeof(osvi));
    osvi.dwOSVersionInfoSize = sizeof(osvi);

    // Use RtlGetVersion as GetVersionEx is deprecated
    typedef LONG(WINAPI * RtlGetVersionPtr)(OSVERSIONINFOEXW *);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        auto RtlGetVersion = reinterpret_cast<RtlGetVersionPtr>(GetProcAddress(ntdll, "RtlGetVersion"));
        if (RtlGetVersion) {
            RtlGetVersion(&osvi);
        }
    }

    strncpy(buf->sysname, "Windows", SW_UTSNAME_LENGTH - 1);

    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_AMD64:
        strncpy(buf->machine, "x86_64", SW_UTSNAME_LENGTH - 1);
        break;
    case PROCESSOR_ARCHITECTURE_ARM64:
        strncpy(buf->machine, "arm64", SW_UTSNAME_LENGTH - 1);
        break;
    case PROCESSOR_ARCHITECTURE_ARM:
        strncpy(buf->machine, "arm", SW_UTSNAME_LENGTH - 1);
        break;
    case PROCESSOR_ARCHITECTURE_INTEL:
        strncpy(buf->machine, "x86", SW_UTSNAME_LENGTH - 1);
        break;
    default:
        strncpy(buf->machine, "unknown", SW_UTSNAME_LENGTH - 1);
        break;
    }

    // Build release string (e.g. "10.0.19045")
    snprintf(buf->release, SW_UTSNAME_LENGTH, "%lu.%lu.%lu",
             osvi.dwMajorVersion, osvi.dwMinorVersion, osvi.dwBuildNumber);

    // Build version string
    snprintf(buf->version, SW_UTSNAME_LENGTH,
             "Windows %lu.%lu Build %lu",
             osvi.dwMajorVersion, osvi.dwMinorVersion, osvi.dwBuildNumber);

    return 0;
}

// ============================================================================
// usleep() - high-resolution sleep
// ============================================================================

int sw_usleep(unsigned int microseconds) {
    HANDLE timer = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    if (timer) {
        LARGE_INTEGER due_time;
        due_time.QuadPart = -(static_cast<LONGLONG>(microseconds) * 10);  // convert to 100-nanosecond intervals
        if (SetWaitableTimer(timer, &due_time, 0, NULL, NULL, 0)) {
            WaitForSingleObject(timer, INFINITE);
        }
        CloseHandle(timer);
        return 0;
    }

    // Fallback: use Sleep for millisecond resolution
    Sleep((microseconds + 999) / 1000);
    return 0;
}

// ============================================================================
// atomic wait/wakeup - WaitOnAddress compatibility
// ============================================================================

using AtomicWaitClock = std::chrono::steady_clock;

struct WindowsAtomicWaitEntry {
    uint32_t waiters = 0;
    uint32_t generation = 0;
    uint32_t notifications = 0;
};

static std::mutex windows_atomic_wait_mutex;
static std::unordered_map<uintptr_t, WindowsAtomicWaitEntry> windows_atomic_wait_entries;

static void windows_atomic_waiter_remove(
    std::unordered_map<uintptr_t, WindowsAtomicWaitEntry>::iterator entry_iterator) {
    WindowsAtomicWaitEntry &entry = entry_iterator->second;
    entry.waiters--;
    if (entry.waiters == 0) {
        windows_atomic_wait_entries.erase(entry_iterator);
    }
}

static DWORD atomic_wait_timeout_msec(bool finite, const AtomicWaitClock::time_point &deadline) {
    if (!finite) {
        return INFINITE;
    }

    double remaining = std::chrono::duration<double, std::milli>(deadline - AtomicWaitClock::now()).count();
    if (remaining <= 0) {
        return 0;
    }
    if (remaining >= static_cast<double>(INFINITE - 1)) {
        return INFINITE - 1;
    }
    return static_cast<DWORD>(std::ceil(remaining));
}

int sw_atomic_futex_wait(sw_atomic_t *atomic, double timeout) {
    if (sw_atomic_cmp_set(atomic, 1, 0)) {
        return 0;
    }

    const bool finite = timeout > 0;
    const auto deadline = finite ? AtomicWaitClock::now() + std::chrono::duration_cast<AtomicWaitClock::duration>(
                                                                std::chrono::duration<double>(timeout))
                                 : AtomicWaitClock::time_point::max();
    uint32_t expected = 0;
    const uintptr_t address = reinterpret_cast<uintptr_t>(atomic);
    uint32_t generation;

    {
        std::lock_guard<std::mutex> lock(windows_atomic_wait_mutex);
        // Close the race between the initial acquire and registering this
        // waiter. Only zero is a waitable state, matching FUTEX_WAIT.
        if (sw_atomic_cmp_set(atomic, 1, 0)) {
            return 0;
        }
        if (sw_atomic_load(atomic) != 0) {
            return sw_atomic_cmp_set(atomic, 1, 0) ? 0 : -1;
        }
        WindowsAtomicWaitEntry &entry = windows_atomic_wait_entries[address];
        generation = entry.generation;
        entry.waiters++;
    }

    while (true) {
        DWORD timeout_msec = atomic_wait_timeout_msec(finite, deadline);
        BOOL awakened = FALSE;
        DWORD error = SW_WIN32_ERROR_TIMEOUT;
        if (!finite || timeout_msec != 0) {
            awakened = WaitOnAddress(atomic, &expected, sizeof(expected), timeout_msec);
            if (!awakened) {
                error = GetLastError();
            }
        }

        std::lock_guard<std::mutex> lock(windows_atomic_wait_mutex);
        auto entry_iterator = windows_atomic_wait_entries.find(address);
        WindowsAtomicWaitEntry &entry = entry_iterator->second;

        if (entry.generation != generation) {
            generation = entry.generation;
            if (entry.notifications > 0) {
                entry.notifications--;
                windows_atomic_waiter_remove(entry_iterator);
                return sw_atomic_cmp_set(atomic, 1, 0) ? 0 : -1;
            }
        }

        if (!awakened && error != SW_WIN32_ERROR_TIMEOUT) {
            windows_atomic_waiter_remove(entry_iterator);
            swoole_set_last_error(error);
            return -1;
        }

        if (finite && AtomicWaitClock::now() >= deadline) {
            windows_atomic_waiter_remove(entry_iterator);
            swoole_set_last_error(ETIMEDOUT);
            return -1;
        }

        // WaitOnAddress may return early. Keep waiting unless wakeup() has
        // assigned this waiter a notification. A nonzero value other than one
        // is not waitable and must fail immediately, as FUTEX_WAIT does.
        if (sw_atomic_load(atomic) != 0) {
            windows_atomic_waiter_remove(entry_iterator);
            return sw_atomic_cmp_set(atomic, 1, 0) ? 0 : -1;
        }
    }
}

int sw_atomic_futex_wakeup(sw_atomic_t *atomic, int n) {
    if (n < 1) {
        swoole_set_last_error(EINVAL);
        return -1;
    }
    uint32_t notified = 0;
    {
        std::lock_guard<std::mutex> lock(windows_atomic_wait_mutex);
        if (!sw_atomic_cmp_set(atomic, 0, 1)) {
            return 0;
        }

        auto entry_iterator = windows_atomic_wait_entries.find(reinterpret_cast<uintptr_t>(atomic));
        if (entry_iterator != windows_atomic_wait_entries.end()) {
            WindowsAtomicWaitEntry &entry = entry_iterator->second;
            const uint32_t available = entry.waiters > entry.notifications ? entry.waiters - entry.notifications : 0;
            notified = std::min<uint32_t>(n, available);
            if (notified > 0) {
                entry.notifications += notified;
                entry.generation++;
            }
        }
    }

    for (uint32_t i = 0; i < notified; i++) {
        WakeByAddressSingle(const_cast<uint32_t *>(atomic));
    }
    return notified;
}

// ============================================================================
// gettimeofday() - get time of day
// ============================================================================

int sw_gettimeofday(struct timeval *tv, struct timezone *tz) {
    if (!tv) {
        errno = EFAULT;
        return -1;
    }

    // GetTickCount64 provides millisecond precision, but we need microsecond.
    // Use QueryPerformanceCounter for higher resolution.
    static LARGE_INTEGER frequency = {0};
    static bool frequency_initialized = false;

    if (!frequency_initialized) {
        QueryPerformanceFrequency(&frequency);
        frequency_initialized = true;
    }

    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);

    // Convert FILETIME (100-ns intervals since 1601-01-01) to Unix epoch
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;

    // Offset from 1601-01-01 to 1970-01-01 in 100-ns intervals
    static const ULONGLONG epoch_offset = 116444736000000000ULL;
    uli.QuadPart -= epoch_offset;

    tv->tv_sec = static_cast<long>(uli.QuadPart / 10000000ULL);
    tv->tv_usec = static_cast<long>((uli.QuadPart % 10000000ULL) / 10);

    if (tz) {
        // Windows does not support timezone info via this interface
        tz->tz_minuteswest = 0;
        tz->tz_dsttime = 0;
    }

    return 0;
}

// ============================================================================
// strndup() - duplicate string with length limit
// ============================================================================

char *sw_strndup(const char *s, size_t n) {
    if (!s) {
        return nullptr;
    }
    size_t len = strlen(s);
    if (len > n) {
        len = n;
    }
    char *result = static_cast<char *>(malloc(len + 1));
    if (!result) {
        return nullptr;
    }
    memcpy(result, s, len);
    result[len] = '\0';
    return result;
}

// ============================================================================
// pread()/pwrite() - positioned file I/O
// ============================================================================

ssize_t sw_pread(int fd, void *buf, size_t count, int64_t offset) {
    HANDLE h = reinterpret_cast<HANDLE>(_get_osfhandle(fd));
    if (h == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }

    OVERLAPPED ov = {};
    ULARGE_INTEGER ul;
    ul.QuadPart = static_cast<ULONGLONG>(offset);
    ov.Offset = ul.LowPart;
    ov.OffsetHigh = ul.HighPart;

    DWORD bytes_read = 0;
    if (!ReadFile(h, buf, static_cast<DWORD>(count), &bytes_read, &ov)) {
        DWORD err = GetLastError();
        if (err == ERROR_HANDLE_EOF) {
            return 0;  // EOF
        }
        errno = (err == ERROR_BROKEN_PIPE) ? 0 : EIO;
        return -1;
    }

    return static_cast<ssize_t>(bytes_read);
}

ssize_t sw_pwrite(int fd, const void *buf, size_t count, int64_t offset) {
    HANDLE h = reinterpret_cast<HANDLE>(_get_osfhandle(fd));
    if (h == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }

    OVERLAPPED ov = {};
    ULARGE_INTEGER ul;
    ul.QuadPart = static_cast<ULONGLONG>(offset);
    ov.Offset = ul.LowPart;
    ov.OffsetHigh = ul.HighPart;

    DWORD bytes_written = 0;
    if (!WriteFile(h, buf, static_cast<DWORD>(count), &bytes_written, &ov)) {
        errno = EIO;
        return -1;
    }

    return static_cast<ssize_t>(bytes_written);
}

ssize_t sw_readv(swSocketFd fd, const struct iovec *iov, int count) {
	ssize_t retval = 0;
    for (int i = 0; i < count; i++) {
        ssize_t n = ::recv(fd, (char *) iov[i].iov_base, iov[i].iov_len, 0);
        if (n < 0) {
            retval = (retval == 0) ? -1 : retval;
            break;
        }
        retval += n;
        if ((size_t) n < iov[i].iov_len) break;
    }
    return retval;
}

ssize_t sw_writev(swSocketFd fd, const struct iovec *iov, int iovcnt) {
	DWORD bytes_sent = 0;
	WSABUF *wsabuf = reinterpret_cast<WSABUF *>(_alloca(iovcnt * sizeof(WSABUF)));
	for (size_t i = 0; i < iovcnt; i++) {
		wsabuf[i].buf = static_cast<char *>(iov[i].iov_base);
		wsabuf[i].len = static_cast<ULONG>(iov[i].iov_len);
	}
	if (WSASend(fd, wsabuf, static_cast<DWORD>(iovcnt), &bytes_sent, 0, nullptr, nullptr) == SOCKET_ERROR) {
		return -1;
	}
	return static_cast<ssize_t>(bytes_sent);
}

// ============================================================================
// socketpair() - create a pair of connected sockets using TCP loopback
// ============================================================================

int sw_socketpair(int domain, int type, int protocol, swSocketFd sv[2]) {
    SOCKET listener = INVALID_SOCKET;
    SOCKET connector = INVALID_SOCKET;
    SOCKET acceptor = INVALID_SOCKET;
    struct sockaddr_in addr;
    int addrlen = sizeof(addr);

    // Create listener socket
    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener == INVALID_SOCKET) {
        goto fail;
    }

    // Bind to loopback on a random port
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;  // let the OS pick a port

    if (bind(listener, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        goto fail;
    }

    if (listen(listener, 1) == SOCKET_ERROR) {
        goto fail;
    }

    // Get the assigned port
    if (getsockname(listener, reinterpret_cast<struct sockaddr *>(&addr), &addrlen) == SOCKET_ERROR) {
        goto fail;
    }

    // Create connector socket
    connector = socket(AF_INET, SOCK_STREAM, 0);
    if (connector == INVALID_SOCKET) {
        goto fail;
    }

    // Connect to the listener
    if (connect(connector, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        goto fail;
    }

    // Accept the connection
    acceptor = accept(listener, nullptr, nullptr);
    if (acceptor == INVALID_SOCKET) {
        goto fail;
    }

    // Close listener - no longer needed
    closesocket(listener);
    listener = INVALID_SOCKET;

    sv[0] = connector;
    sv[1] = acceptor;
    return 0;

fail:
    if (listener != INVALID_SOCKET) closesocket(listener);
    if (connector != INVALID_SOCKET) closesocket(connector);
    if (acceptor != INVALID_SOCKET) closesocket(acceptor);
    errno = EIO;
    return -1;
}

// ============================================================================
// setsockopt keepalive compatibility
// ============================================================================

int sw_setsockopt_keepalive(int sockfd, int idle, int interval, int count) {
    DWORD val;

    // Enable keepalive
    val = 1;
    if (setsockopt(sockfd, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char *>(&val), sizeof(val)) != 0) {
        return SOCKET_ERROR;
    }

    // TCP_KEEPALIVE is the Windows equivalent of TCP_KEEPIDLE (in milliseconds)
    val = static_cast<DWORD>(idle * 1000);
    if (setsockopt(sockfd, IPPROTO_TCP, TCP_KEEPALIVE, reinterpret_cast<const char *>(&val), sizeof(val)) != 0) {
        return SOCKET_ERROR;
    }

    // TCP_KEEPINTVL (Windows 10+)
#ifdef TCP_KEEPINTVL
    val = static_cast<DWORD>(interval * 1000);
    setsockopt(sockfd, IPPROTO_TCP, TCP_KEEPINTVL, reinterpret_cast<const char *>(&val), sizeof(val));
#endif

    // TCP_KEEPCNT (Windows 10+)
#ifdef TCP_KEEPCNT
    val = static_cast<DWORD>(count);
    setsockopt(sockfd, IPPROTO_TCP, TCP_KEEPCNT, reinterpret_cast<const char *>(&val), sizeof(val));
#endif

    return 0;
}

// ============================================================================
// flock() - file locking (using LockFileEx/UnlockFileEx)
// ============================================================================

int sw_flock(int fd, int operation) {
    HANDLE h = reinterpret_cast<HANDLE>(_get_osfhandle(fd));
    if (h == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }

    DWORD flags = 0;
    if (operation & LOCK_NB) {
        flags |= LOCKFILE_FAIL_IMMEDIATELY;
    }

    OVERLAPPED ov = {};
    DWORD reserved = 0;

    if (operation & LOCK_UN) {
        // Unlock
        if (!UnlockFileEx(h, reserved, MAXDWORD, MAXDWORD, &ov)) {
            errno = EIO;
            return -1;
        }
    } else if (operation & LOCK_EX) {
        // Exclusive lock
        if (!LockFileEx(h, flags, reserved, MAXDWORD, MAXDWORD, &ov)) {
            errno = (GetLastError() == ERROR_LOCK_VIOLATION) ? EWOULDBLOCK : EIO;
            return -1;
        }
    } else if (operation & LOCK_SH) {
        // Shared lock
        if (!LockFileEx(h, flags | 0x00000000, reserved, MAXDWORD, MAXDWORD, &ov)) {
            // 0x00000000 = no LOCKFILE_EXCLUSIVE_LOCK means shared lock
            errno = (GetLastError() == ERROR_LOCK_VIOLATION) ? EWOULDBLOCK : EIO;
            return -1;
        }
    }

    return 0;
}

// ============================================================================
// fsync() - flush file buffers to disk
// ============================================================================

int sw_fsync(int fd) {
    HANDLE h = reinterpret_cast<HANDLE>(_get_osfhandle(fd));
    if (h == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }
    if (!FlushFileBuffers(h)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

// ============================================================================
// ftruncate() - truncate file to specified length
// ============================================================================

int sw_ftruncate(int fd, int64_t length) {
    HANDLE h = reinterpret_cast<HANDLE>(_get_osfhandle(fd));
    if (h == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        return -1;
    }

    LARGE_INTEGER li;
    li.QuadPart = length;
    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) {
        errno = EIO;
        return -1;
    }
    if (!SetEndOfFile(h)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

// ============================================================================
// getrlimit()/setrlimit() - stubs (not supported on Windows)
// ============================================================================

int sw_getrlimit(int /*resource*/, struct rlimit *rlim) {
    if (!rlim) {
        errno = EFAULT;
        return -1;
    }
    // Return some reasonable defaults
    rlim->rlim_cur = 512;  // Windows default FD limit
    rlim->rlim_max = 2048;
    return 0;
}

int sw_setrlimit(int /*resource*/, const struct rlimit * /*rlim*/) {
    errno = ENOSYS;
    return -1;
}

// ============================================================================
// wait()/waitpid() - process waiting (limited on Windows)
// ============================================================================

pid_t sw_wait(int *status) {
    return sw_waitpid(-1, status, 0);
}

pid_t sw_waitpid(pid_t pid, int *status, int options) {
    if (!status) {
        errno = EFAULT;
        return -1;
    }

    HANDLE hProcess;
    if (pid > 0) {
        hProcess = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
        if (!hProcess) {
            errno = ECHILD;
            return -1;
        }
    } else {
        // Waiting for any child process is not fully supported on Windows
        errno = ENOSYS;
        return -1;
    }

    DWORD wait_ms = (options & WNOHANG) ? 0 : INFINITE;
    DWORD result = WaitForSingleObject(hProcess, wait_ms);

    if (result == WAIT_TIMEOUT) {
        CloseHandle(hProcess);
        return 0;  // WNOHANG and process hasn't exited
    }

    if (result == WAIT_FAILED) {
        CloseHandle(hProcess);
        errno = ECHILD;
        return -1;
    }

    // Get exit code
    DWORD exit_code = 0;
    if (!GetExitCodeProcess(hProcess, &exit_code)) {
        CloseHandle(hProcess);
        errno = ECHILD;
        return -1;
    }

    // Encode exit status in POSIX-compatible format
    *status = (exit_code & 0xFF) << 8;

    CloseHandle(hProcess);
    return pid;
}

// ============================================================================
// kill() - send signal to process (limited on Windows)
// ============================================================================

int sw_kill(pid_t pid, int sig) {
    HANDLE hProcess = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, static_cast<DWORD>(pid));
    if (!hProcess) {
        errno = ESRCH;
        return -1;
    }

    int ret = 0;
    if (sig == SIGKILL) {
        // TerminateProcess is the Windows equivalent of SIGKILL
        if (!TerminateProcess(hProcess, 1)) {
            errno = EPERM;
            ret = -1;
        }
    } else if (sig == SIGTERM) {
        // Try to post a WM_CLOSE message to the process's windows
        // This is a best-effort approach; console processes need Ctrl+C
        EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL {
            DWORD pid;
            GetWindowThreadProcessId(hwnd, &pid);
            if (pid == static_cast<DWORD>(lParam)) {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
            return TRUE;
        }, static_cast<LPARAM>(pid));

        // For console processes, try GenerateConsoleCtrlEvent
        // This only works if the target is in the same console group
        GenerateConsoleCtrlEvent(CTRL_C_EVENT, static_cast<DWORD>(pid));
    }
    // For other signals, we silently succeed (Windows doesn't support POSIX signals)

    CloseHandle(hProcess);
    return ret;
}

// ============================================================================
// access() - check file accessibility
// ============================================================================

int sw_access(const char *path, int mode) {
    if (!path) {
        errno = EFAULT;
        return -1;
    }

    // _access on Windows supports: 0=exist, 2=write, 4=read, 6=read+write
    // This maps directly to R_OK=4, W_OK=2, X_OK=1, F_OK=0
    // X_OK is not meaningful on Windows; treat as existence check
    int win_mode = 0;
    if (mode & R_OK) win_mode |= 4;
    if (mode & W_OK) win_mode |= 2;
    if (mode & X_OK) {
        // X_OK: on Windows, just check existence (no execute permission concept)
        win_mode |= 0;
    }
    if (mode == F_OK) win_mode = 0;

    return _access(path, win_mode);
}

// ============================================================================
// open() - open file handle
// ============================================================================
int sw_open(const char *path, int oflags, int mode) {
	int fd_;
	// Convert Unix flags to Windows flags
	DWORD dwDesiredAccess = 0;
	DWORD dwCreationDisposition = 0;
	DWORD dwFlagsAndAttributes = FILE_ATTRIBUTE_NORMAL;

	// Set access mode
	if (oflags & O_WRONLY) {
		dwDesiredAccess = GENERIC_WRITE;
	} else if (oflags & O_RDWR) {
		dwDesiredAccess = GENERIC_READ | GENERIC_WRITE;
	} else {
		dwDesiredAccess = GENERIC_READ;
	}

	// Set creation disposition
	if (oflags & O_CREAT) {
		if (oflags & O_EXCL) {
			dwCreationDisposition = CREATE_NEW;
		} else if (oflags & O_TRUNC) {
			dwCreationDisposition = CREATE_ALWAYS;
		} else {
			dwCreationDisposition = OPEN_ALWAYS;
		}
	} else {
		if (oflags & O_TRUNC) {
			dwCreationDisposition = TRUNCATE_EXISTING;
		} else {
			dwCreationDisposition = OPEN_EXISTING;
		}
	}

	// Handle APPEND flag
	if (oflags & O_APPEND) {
		dwDesiredAccess = GENERIC_WRITE;
		dwCreationDisposition = OPEN_ALWAYS;
	}

	HANDLE hFile = CreateFileA(
		path,
		dwDesiredAccess,
		FILE_SHARE_READ | FILE_SHARE_WRITE,
		NULL,
		dwCreationDisposition,
		dwFlagsAndAttributes,
		NULL
	);

	if (hFile == INVALID_HANDLE_VALUE) {
		fd_ = -1;
	} else {
		// Convert HANDLE to file descriptor
		int posix_flags = 0;
		if (oflags & O_RDWR) {
			posix_flags = _O_RDWR;
		} else if (oflags & O_WRONLY) {
			posix_flags = _O_WRONLY;
		} else {
			posix_flags = _O_RDONLY;
		}
		if (oflags & O_APPEND) {
			posix_flags |= _O_APPEND;
		}
#ifdef O_BINARY
		if (oflags & O_BINARY) {
			posix_flags |= _O_BINARY;
		}
#endif

		fd_ = _open_osfhandle((intptr_t)hFile, posix_flags);
		if (fd_ < 0) {
			CloseHandle(hFile);
		}
	}
	return fd_;
}

// ============================================================================
// Directory traversal (opendir/readdir/closedir)
// ============================================================================

DIR *sw_opendir(const char *name) {
    if (!name) {
        errno = EFAULT;
        return nullptr;
    }
    size_t len = strlen(name);
    if (len == 0) {
        errno = ENOENT;
        return nullptr;
    }

    DIR *dir = static_cast<DIR *>(sw_malloc(sizeof(DIR)));
    if (!dir) {
        errno = ENOMEM;
        return nullptr;
    }
    memset(dir, 0, sizeof(DIR));

    // Build search path with wildcard
    char *search_path = static_cast<char *>(sw_malloc(len + 3));
    if (!search_path) {
        sw_free(dir);
        errno = ENOMEM;
        return nullptr;
    }
    strcpy(search_path, name);
    if (name[len - 1] != '/' && name[len - 1] != '\\') {
        strcat(search_path, "\\");
    }
    strcat(search_path, "*");

    // Convert to wide string
    int wlen = MultiByteToWideChar(CP_UTF8, 0, search_path, -1, nullptr, 0);
    wchar_t *wsearch_path = static_cast<wchar_t *>(sw_malloc(wlen * sizeof(wchar_t)));
    if (!wsearch_path) {
        sw_free(search_path);
        sw_free(dir);
        errno = ENOMEM;
        return nullptr;
    }
    MultiByteToWideChar(CP_UTF8, 0, search_path, -1, wsearch_path, wlen);
    sw_free(search_path);

    dir->handle = FindFirstFileW(wsearch_path, &dir->find_data);
    sw_free(wsearch_path);

    if (dir->handle == INVALID_HANDLE_VALUE) {
        sw_free(dir);
        errno = ENOENT;
        return nullptr;
    }
    dir->first = 1;
    return dir;
}

struct dirent *sw_readdir(DIR *dir) {
    if (!dir || dir->handle == INVALID_HANDLE_VALUE) {
        return nullptr;
    }

    if (dir->first) {
        dir->first = 0;
    } else {
        if (!FindNextFileW(dir->handle, &dir->find_data)) {
            return nullptr;
        }
    }

    // Convert wide filename to UTF-8
    WideCharToMultiByte(CP_UTF8, 0, dir->find_data.cFileName, -1, dir->entry.d_name, 260, nullptr, nullptr);
    dir->entry.d_namlen = static_cast<unsigned short>(strlen(dir->entry.d_name));

    // Map Windows file attributes to d_type
    if (dir->find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        dir->entry.d_type = 4;  // DT_DIR
    } else {
        dir->entry.d_type = 8;  // DT_REG
    }

    return &dir->entry;
}

int sw_closedir(DIR *dir) {
    if (!dir) {
        errno = EBADF;
        return -1;
    }
    if (dir->handle != INVALID_HANDLE_VALUE) {
        FindClose(dir->handle);
    }
    sw_free(dir);
    return 0;
}

// ============================================================================
// memmem() - find byte sequence in memory
// ============================================================================

void *swoole_memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen) {
    if (needlelen == 0) {
        return const_cast<void *>(haystack);
    }
    if (haystacklen < needlelen) {
        return nullptr;
    }
    const char *hs = static_cast<const char *>(haystack);
    const char *ne = static_cast<const char *>(needle);
    for (size_t i = 0; i <= haystacklen - needlelen; i++) {
        if (hs[i] == ne[0] && memcmp(hs + i, ne, needlelen) == 0) {
            return const_cast<char *>(hs + i);
        }
    }
    return nullptr;
}

// ============================================================================
// nanosleep() - high-resolution sleep
// ============================================================================

int sw_nanosleep(const struct timespec *req, struct timespec *rem) {
    if (!req) {
        errno = EFAULT;
        return -1;
    }
    DWORD ms = (DWORD)(req->tv_sec * 1000 + req->tv_nsec / 1000000);
    if (ms == 0 && req->tv_nsec > 0) {
        ms = 1;  // minimum 1ms on Windows
    }
    Sleep(ms);
    if (rem) {
        rem->tv_sec = 0;
        rem->tv_nsec = 0;
    }
    return 0;
}

// ============================================================================
// strptime() - parse date/time string (minimal implementation)
// ============================================================================

char *sw_strptime(const char *buf, const char *fmt, struct tm *tm) {
    if (!buf || !fmt || !tm) {
        return nullptr;
    }
    // Minimal implementation: only support the format strings used by Swoole
    // RFC1123: "%a, %d %b %Y %H:%M:%S GMT"
    // RFC850:  "%A, %d-%b-%y %H:%M:%S GMT"
    // asctime: "%a %b %d %H:%M:%S %Y"

    // Use sscanf for simple parsing - not fully POSIX compliant but sufficient
    memset(tm, 0, sizeof(struct tm));

    char month[4] = {0};
    int day = 0, year = 0, hour = 0, min = 0, sec = 0;
    int n = 0;
    const char *p = buf;

    // Try RFC1123/1123-like format: "Thu, 01 Jan 2024 00:00:00 GMT"
    n = sscanf(buf, "%*3s, %2d %3s %4d %2d:%2d:%2d", &day, month, &year, &hour, &min, &sec);
    if (n >= 6) {
        static const char *months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                       "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
        tm->tm_mday = day;
        tm->tm_year = year - 1900;
        tm->tm_hour = hour;
        tm->tm_min = min;
        tm->tm_sec = sec;
        for (int i = 0; i < 12; i++) {
            if (strcmp(month, months[i]) == 0) {
                tm->tm_mon = i;
                break;
            }
        }
        // Find the end of the parsed portion
        while (*p && *p != 'G' && *p != 'U') p++;
        while (*p && *p != ' ') p++;
        return const_cast<char *>(p);
    }

    // Try asctime format: "Thu Jan  1 00:00:00 2024"
    n = sscanf(buf, "%*3s %3s %2d %2d:%2d:%2d %4d", month, &day, &hour, &min, &sec, &year);
    if (n >= 6) {
        static const char *months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                       "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
        tm->tm_mday = day;
        tm->tm_year = year - 1900;
        tm->tm_hour = hour;
        tm->tm_min = min;
        tm->tm_sec = sec;
        for (int i = 0; i < 12; i++) {
            if (strcmp(month, months[i]) == 0) {
                tm->tm_mon = i;
                break;
            }
        }
        while (*p && *p >= '0' && *p <= '9') p++;
        return const_cast<char *>(p);
    }

    // Fallback: return nullptr for unsupported formats
    return nullptr;
}

// ============================================================================
// socket and error compatibility wrappers
// ============================================================================

swSocketFd sw_dup(swSocketFd fd) {
    WSAPROTOCOL_INFOW protocol_info;
    if (WSADuplicateSocketW(fd, GetCurrentProcessId(), &protocol_info) != 0) {
        errno = sw_socket_errno();
        return SW_BAD_SOCKET;
    }
    swSocketFd new_fd =
        WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &protocol_info, 0, WSA_FLAG_OVERLAPPED);
    if (new_fd == SW_BAD_SOCKET) {
        errno = sw_socket_errno();
    }
    return new_fd;
}

int sw_close_socket(swSocketFd fd) {
    return closesocket(fd);
}

int sw_close_file(int fd) {
    return _close(fd);
}

int sw_errno() {
    return sw_socket_errno();
}

void sw_set_errno(int error) {
    WSASetLastError(error);
}

const char *sw_win32_strerror(DWORD error) {
    static thread_local char buffer[256];
    buffer[0] = '\0';

    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr,
                   error,
                   MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
                   buffer,
                   sizeof(buffer),
                   nullptr);
    for (char *p = buffer; *p; p++) {
        if (*p == '\r' || *p == '\n') {
            *p = '\0';
            break;
        }
    }
    return buffer;
}

int sw_socket_errno(void) {
    int wsa_err = WSAGetLastError();
    switch (wsa_err) {
    case 0:
        return 0;
    case WSAEINTR:
        return EINTR;
    case WSAEBADF:
        return EBADF;
    case WSAEACCES:
        return EACCES;
    case WSAEFAULT:
        return EFAULT;
    case WSAEINVAL:
        return EINVAL;
    case WSAEMFILE:
        return EMFILE;
    case WSAEWOULDBLOCK:
        return EAGAIN;  // EWOULDBLOCK == EAGAIN on most platforms
    case WSAEINPROGRESS:
        return EINPROGRESS;
    case WSAEALREADY:
        return EALREADY;
    case WSAENOTSOCK:
        return ENOTSOCK;
    case WSAEDESTADDRREQ:
        return EDESTADDRREQ;
    case WSAEMSGSIZE:
        return EMSGSIZE;
    case WSAEPROTOTYPE:
        return EPROTOTYPE;
    case WSAENOPROTOOPT:
        return ENOPROTOOPT;
    case WSAEPROTONOSUPPORT:
        return EPROTONOSUPPORT;
    case WSAESOCKTNOSUPPORT:
        return ESOCKTNOSUPPORT;
    case WSAEOPNOTSUPP:
        return EOPNOTSUPP;
    case WSAEPFNOSUPPORT:
        return EPFNOSUPPORT;
    case WSAEAFNOSUPPORT:
        return EAFNOSUPPORT;
    case WSAEADDRINUSE:
        return EADDRINUSE;
    case WSAEADDRNOTAVAIL:
        return EADDRNOTAVAIL;
    case WSAENETDOWN:
        return ENETDOWN;
    case WSAENETUNREACH:
        return ENETUNREACH;
    case WSAENETRESET:
        return ENETRESET;
    case WSAECONNABORTED:
        return ECONNABORTED;
    case WSAECONNRESET:
        return ECONNRESET;
    case WSAENOBUFS:
        return ENOBUFS;
    case WSAEISCONN:
        return EISCONN;
    case WSAENOTCONN:
        return ENOTCONN;
    case WSAESHUTDOWN:
        return ESHUTDOWN;
    case WSAETIMEDOUT:
        return ETIMEDOUT;
    case WSAECONNREFUSED:
        return ECONNREFUSED;
    case WSAEHOSTDOWN:
        return EHOSTDOWN;
    case WSAEHOSTUNREACH:
        return EHOSTUNREACH;
    // IOCP socket completions report Win32 system codes through GetQueuedCompletionStatus().
    case ERROR_NETNAME_DELETED:
        return ECONNRESET;
    case ERROR_CONNECTION_ABORTED:
        return ECONNABORTED;
    case ERROR_CONNECTION_REFUSED:
    case ERROR_PORT_UNREACHABLE:
        return ECONNREFUSED;
    case ERROR_HOST_UNREACHABLE:
        return EHOSTUNREACH;
    case ERROR_NETWORK_UNREACHABLE:
        return ENETUNREACH;
    case ERROR_SEM_TIMEOUT:
        return ETIMEDOUT;
    case ERROR_NO_SYSTEM_RESOURCES:
        return ENOBUFS;
    case WSA_OPERATION_ABORTED:
    case WSAECANCELLED:
        return ECANCELED;
    default:
        // Return unknown WSA errors unchanged.
        return wsa_err;
    }
}

#endif  // _WIN32
