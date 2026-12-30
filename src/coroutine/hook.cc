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

#ifndef _WIN32
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <netdb.h>
#include <poll.h>
#include <dirent.h>
#else
#include <sys/stat.h>
#include <io.h>
#endif

#include <chrono>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "swoole_coroutine_system.h"
#include "swoole_socket_impl.h"
#ifndef _WIN32
#include "swoole_iouring.h"
#else
#include "swoole_iocp.h"
#endif

using swoole::AsyncEvent;
using swoole::Coroutine;
using swoole::EventType;
using swoole::translate_events_from_poll;
using swoole::translate_events_to_poll;
using swoole::async::dispatch;
using swoole::coroutine::async;
using swoole::coroutine::PollSocket;
using swoole::coroutine::System;

#ifdef SW_USE_IOURING
using swoole::Iouring;
#elif defined(_WIN32)
using swoole::Iocp;
#define SW_USE_IOCP_FILE 1
#define SW_USE_ASYNC 1
#else
#define SW_USE_ASYNC 1
#endif

static std::unordered_map<swSocketFd, std::shared_ptr<SocketImpl>> socket_map{SW_CORE_MAP_INIT_SIZE};
static std::mutex socket_map_lock;

#if defined(__APPLE__) || defined(__MACH__)
static int fdatasync(int fd) {
    return fcntl(fd, F_FULLFSYNC);
}
#endif

static sw_inline bool is_no_coro() {
    return SwooleTG.reactor == nullptr || !Coroutine::get_current();
}

static sw_inline std::shared_ptr<SocketImpl> get_socket(swSocketFd sockfd) {
    std::unique_lock<std::mutex> _lock(socket_map_lock);
    auto socket_iterator = socket_map.find(sockfd);
    if (socket_iterator == socket_map.end()) {
        errno = ENOTSOCK;
        return nullptr;
    }
    return socket_iterator->second;
}

static sw_inline std::shared_ptr<SocketImpl> get_socket_ex(swSocketFd sockfd) {
    if (sw_unlikely(is_no_coro())) {
        errno = EWOULDBLOCK;
        return nullptr;
    }
    return get_socket(sockfd);
}

// An fd closed outside the hook (e.g. natively, out of a coroutine) leaves its entry behind. The entry no
// longer owns the descriptor, so it must never close it: the number may belong to a new owner by then.
static std::shared_ptr<SocketImpl> release_stale_entry(swSocketFd sockfd) {
    auto entry = socket_map.find(sockfd);
    if (entry == socket_map.end()) {
        return nullptr;
    }
    auto stale = std::move(entry->second);
    socket_map.erase(entry);
    stale->move_fd();
    return stale;
}

static void register_socket(swSocketFd sockfd, const std::shared_ptr<SocketImpl> &socket) {
    std::shared_ptr<SocketImpl> stale;
    do {
        std::unique_lock<std::mutex> _lock(socket_map_lock);
        stale = release_stale_entry(sockfd);
        socket_map[sockfd] = socket;
    } while (0);
}

// Detach the wrapper of an fd that is about to be closed or taken over by the caller.
static bool detach_socket(swSocketFd sockfd) {
    std::shared_ptr<SocketImpl> detached;
    std::unique_lock<std::mutex> _lock(socket_map_lock);
    detached = release_stale_entry(sockfd);
    return detached != nullptr;
}

std::shared_ptr<SocketImpl> swoole_coroutine_get_socket_object(swSocketFd sockfd) {
    return get_socket(sockfd);
}

std::shared_ptr<SocketImpl> swoole_coroutine_get_socket_object_ex(swSocketFd sockfd) {
    return get_socket_ex(sockfd);
}

SW_EXTERN_C_BEGIN
int swoole_coroutine_socket(int domain, int type, int protocol) {
    if (sw_unlikely(is_no_coro())) {
        return (int) ::socket(domain, type, protocol);
    }
    auto socket = std::make_shared<SocketImpl>(domain, type, protocol);
    swSocketFd fd = socket->get_fd();
    if (sw_unlikely(fd == SW_BAD_SOCKET)) {
        return -1;
    } else {
        register_socket(fd, socket);
    }
    return (int) fd;
}

ssize_t swoole_coroutine_send(int sockfd, const void *buf, size_t len, int flags) {
    auto socket = get_socket_ex(sockfd);
    if (sw_unlikely(socket == nullptr)) {
#ifdef _WIN32
        return ::send(sockfd, static_cast<const char *>(buf), static_cast<int>(len), flags);
#else
        return ::send(sockfd, buf, len, flags);
#endif
    }
    return socket->send(buf, len);
}

ssize_t swoole_coroutine_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    auto socket = get_socket_ex(sockfd);
    if (sw_unlikely(socket == nullptr)) {
#ifndef _WIN32
        return ::sendmsg(sockfd, msg, flags);
#else
        // Windows does not have sendmsg; return error
        errno = ENOSYS;
        return -1;
#endif
    }
    return socket->sendmsg(msg, flags);
}

ssize_t swoole_coroutine_recvmsg(int sockfd, struct msghdr *msg, int flags) {
    auto socket = get_socket_ex(sockfd);
    if (sw_unlikely(socket == nullptr)) {
#ifndef _WIN32
        return ::recvmsg(sockfd, msg, flags);
#else
        // Windows does not have recvmsg; return error
        errno = ENOSYS;
        return -1;
#endif
    }
    return socket->recvmsg(msg, flags);
}

ssize_t swoole_coroutine_recv(int sockfd, void *buf, size_t len, int flags) {
    auto socket = get_socket_ex(sockfd);
    if (sw_unlikely(socket == nullptr)) {
#ifdef _WIN32
        return ::recv(sockfd, static_cast<char *>(buf), static_cast<int>(len), flags);
#else
        return ::recv(sockfd, buf, len, flags);
#endif
    }
    if (flags & MSG_PEEK) {
        return socket->peek(buf, len, flags);
    } else {
        return socket->recv(buf, len);
    }
}

int swoole_coroutine_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    auto socket = get_socket_ex(sockfd);
    if (sw_unlikely(socket == nullptr)) {
        return ::connect(sockfd, addr, addrlen);
    }
    return socket->connect(addr, addrlen) ? 0 : -1;
}

int swoole_coroutine_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    auto socket = get_socket_ex(sockfd);
    if (sw_unlikely(socket == nullptr)) {
        return ::accept(sockfd, addr, addrlen);
    }

    auto conn = socket->accept(0);
    if (!conn) {
        return -1;
    }

    // Like accept(2): addr and addrlen are optional, and the address is truncated to the caller's buffer.
    if (addr != nullptr && addrlen != nullptr) {
        const socklen_t peer_len = conn->get_socket()->info.len;
        memcpy(addr, &conn->get_socket()->info.addr.ss, SW_MIN(*addrlen, peer_len));
        *addrlen = peer_len;
    }

    register_socket(conn->get_fd(), std::shared_ptr<SocketImpl>(conn));
    return conn->get_fd();
}

int swoole_coroutine_poll_fake(struct pollfd *fds, nfds_t nfds, int timeout) {
    if (nfds != 1) {
        swoole_set_last_error(SW_ERROR_INVALID_PARAMS);
        swoole_warning("fake poll() implementation, only supports one fd");
        return -1;
    }
    auto socket = get_socket_ex(fds[0].fd);
    if (sw_unlikely(timeout == 0 || socket == nullptr)) {
        return poll(fds, nfds, timeout);
    }
    socket->set_timeout((double) timeout / 1000);
    if (fds[0].events & POLLIN) {
        fds[0].revents |= POLLIN;
    }
    if (fds[0].events & POLLOUT) {
        fds[0].revents |= POLLOUT;
    }
    return 1;
}

int swoole_coroutine_poll(struct pollfd *fds, nfds_t nfds, int timeout) {
    if (sw_unlikely(is_no_coro() || timeout == 0)) {
#ifdef _WIN32
        // Winsock rejects an empty set. Match poll's timer-only behavior.
        if (nfds == 0) {
            if (timeout != 0) {
                Sleep(timeout < 0 ? INFINITE : static_cast<DWORD>(timeout));
            }
            return 0;
        }
#endif
        return poll(fds, nfds, timeout);
    }

    // Preserve native immediate readiness, invalid-fd handling and per-entry revents.
    int retval = nfds ? ::poll(fds, nfds, 0) : 0;
    if (retval != 0) {
        return retval;
    }

#ifdef SW_USE_IOURING
    if (nfds == 1 && static_cast<int64_t>(fds[0].fd) >= 0) {
        retval = Iouring::poll(fds, nfds, timeout);
        return retval < 0 && errno == ETIMEDOUT ? 0 : retval;
    }
#endif

    std::unordered_map<swSocketFd, PollSocket> _fds;
    for (nfds_t i = 0; i < nfds; i++) {
        // Negative descriptors are ignored by poll(), including their requested events.
        if (static_cast<int64_t>(fds[i].fd) < 0) {
            continue;
        }
        const int events = translate_events_from_poll(fds[i].events) | SW_EVENT_ERROR;
        auto entry = _fds.emplace(static_cast<swSocketFd>(fds[i].fd), PollSocket(events, nullptr));
        entry.first->second.events |= events;
    }

    if (_fds.empty()) {
        auto *co = Coroutine::get_current_safe();
        co->yield_ex((double) timeout / 1000);
        if (co->is_canceled()) {
            errno = ECANCELED;
            return -1;
        }
        return 0;
    }

    using Clock = std::chrono::steady_clock;
    const auto started = Clock::now();
    double remaining = (double) timeout / 1000;
    do {
        if (!System::socket_poll(_fds, remaining)) {
            return errno == ETIMEDOUT ? 0 : -1;
        }

        // The reactor merges descriptors; the native probe restores each original mask,
        // duplicate entry and unconditional error/hangup bit without lossy event translation.
        retval = ::poll(fds, nfds, 0);
        if (retval != 0) {
            return retval;
        }
        // Another coroutine may have consumed readiness before our deferred wakeup.
        // Keep one deadline rather than restarting the timeout after such a wakeup.
        if (timeout > 0) {
            remaining = (double) timeout / 1000 - std::chrono::duration<double>(Clock::now() - started).count();
            if (remaining <= 0) {
                return 0;
            }
        }
    } while (true);
}

int swoole_coroutine_socket_create(int fd) {
    if (sw_unlikely(is_no_coro())) {
        return -1;
    }
    auto socket = std::make_shared<SocketImpl>((swSocketFd) fd, SW_SOCK_RAW);
    swSocketFd _fd = socket->get_fd();
    if (sw_unlikely(_fd == SW_BAD_SOCKET)) {
        return -1;
    }
    socket->get_socket()->set_nonblock();
    register_socket((swSocketFd) fd, socket);
    return 0;
}

int swoole_coroutine_socket_unwrap(int fd) {
    return detach_socket((swSocketFd) fd) ? 0 : -1;
}

uint8_t swoole_coroutine_socket_exists(int fd) {
    std::unique_lock<std::mutex> _lock(socket_map_lock);
    return socket_map.find((swSocketFd) fd) != socket_map.end();
}

FILE *swoole_coroutine_fopen(const char *pathname, const char *mode) {
    if (sw_unlikely(is_no_coro())) {
        return fopen(pathname, mode);
    }

    FILE *retval = nullptr;
    async([&]() { retval = fopen(pathname, mode); });
    return retval;
}

FILE *swoole_coroutine_fdopen(int fd, const char *mode) {
    if (sw_unlikely(is_no_coro())) {
        return fdopen(fd, mode);
    }

    FILE *retval = nullptr;
    async([&]() { retval = fdopen(fd, mode); });
    return retval;
}

FILE *swoole_coroutine_freopen(const char *pathname, const char *mode, FILE *stream) {
    if (sw_unlikely(is_no_coro())) {
        return freopen(pathname, mode, stream);
    }

    FILE *retval = nullptr;
    async([&]() { retval = freopen(pathname, mode, stream); });
    return retval;
}

size_t swoole_coroutine_fread(void *ptr, size_t size, size_t nmemb, FILE *stream) {
    if (sw_unlikely(is_no_coro())) {
        return fread(ptr, size, nmemb, stream);
    }

    size_t retval = 0;
    async([&]() { retval = fread(ptr, size, nmemb, stream); });
    return retval;
}

size_t swoole_coroutine_fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
    if (sw_unlikely(is_no_coro())) {
        return fwrite(ptr, size, nmemb, stream);
    }

    size_t retval = 0;
    async([&]() { retval = fwrite(ptr, size, nmemb, stream); });
    return retval;
}

char *swoole_coroutine_fgets(char *s, int size, FILE *stream) {
    if (sw_unlikely(is_no_coro())) {
        return fgets(s, size, stream);
    }

    char *retval = nullptr;
    async([&]() { retval = fgets(s, size, stream); });
    return retval;
}

int swoole_coroutine_fputs(const char *s, FILE *stream) {
    if (sw_unlikely(is_no_coro())) {
        return fputs(s, stream);
    }

    int retval = -1;
    async([&]() { retval = fputs(s, stream); });
    return retval;
}

int swoole_coroutine_feof(FILE *stream) {
    if (sw_unlikely(is_no_coro())) {
        return feof(stream);
    }

    int retval = -1;
    async([&]() { retval = feof(stream); });
    return retval;
}

int swoole_coroutine_fflush(FILE *stream) {
    if (sw_unlikely(is_no_coro())) {
        return fflush(stream);
    }

    int retval = -1;
    async([&]() { retval = fflush(stream); });
    return retval;
}

int swoole_coroutine_fclose(FILE *stream) {
    if (sw_unlikely(is_no_coro())) {
        return fclose(stream);
    }

    int retval = -1;
    async([&]() { retval = fclose(stream); });
    return retval;
}

DIR *swoole_coroutine_opendir(const char *name) {
    if (sw_unlikely(is_no_coro())) {
        return sw_opendir(name);
    }

    DIR *retval = nullptr;
    async([&]() { retval = sw_opendir(name); });
    return retval;
}

struct dirent *swoole_coroutine_readdir(DIR *dirp) {
    if (sw_unlikely(is_no_coro())) {
        return sw_readdir(dirp);
    }

    struct dirent *retval;
    async([&retval, dirp]() { retval = sw_readdir(dirp); });
    return retval;
}

int swoole_coroutine_closedir(DIR *dirp) {
    if (sw_unlikely(is_no_coro())) {
        return sw_closedir(dirp);
    }

    int retval = -1;
    async([&]() { retval = sw_closedir(dirp); });
    return retval;
}

void swoole_coroutine_sleep(int sec) {
    System::sleep((double) sec);
}

void swoole_coroutine_usleep(int usec) {
    System::sleep((double) usec / 1000000);
}

int swoole_coroutine_socket_set_timeout(int sockfd, int which, double timeout) {
    auto socket = get_socket_ex(sockfd);
    if (sw_unlikely(socket == nullptr)) {
        errno = EINVAL;
        return -1;
    }
    if (which == SO_RCVTIMEO) {
        socket->set_timeout(timeout, SW_TIMEOUT_READ);
        return 0;
    } else if (which == SO_SNDTIMEO) {
        socket->set_timeout(timeout, SW_TIMEOUT_WRITE);
        return 0;
    } else {
        errno = EINVAL;
        return -1;
    }
}

int swoole_coroutine_socket_set_connect_timeout(int sockfd, double timeout) {
    auto socket = get_socket_ex(sockfd);
    if (sw_unlikely(socket == nullptr)) {
        errno = EINVAL;
        return -1;
    }
    socket->set_timeout(timeout, SW_TIMEOUT_DNS | SW_TIMEOUT_CONNECT);
    return 0;
}

int swoole_coroutine_socket_wait_event(int sockfd, int event, double timeout) {
    auto socket = get_socket_ex(sockfd);
    if (sw_unlikely(socket == nullptr)) {
        pollfd poll_ev{};
        poll_ev.fd = sockfd;
        poll_ev.events = translate_events_to_poll(event);
        return poll(&poll_ev, 1, static_cast<int>(timeout * 1000)) == 1 ? SW_OK : SW_ERR;
    }
    return socket->poll(static_cast<EventType>(event), timeout) ? SW_OK : SW_ERR;
}

int swoole_coroutine_getaddrinfo(const char *name, const char *service, const addrinfo *req, addrinfo **pai) {
    int retval = -1;
    async([&]() { retval = getaddrinfo(name, service, req, pai); });
    return retval;
}

namespace {
// Copy of the lookup result, the libc buffer may be reused by other lookups.
struct HostEntCopy {
    hostent ent;
    std::string strings;
    std::vector<char *> aliases;
    std::vector<char *> addrs;
};

void copy_hostent(const hostent *src, HostEntCopy &dst) {
    size_t total = strlen(src->h_name) + 1;
    size_t n_alias = 0, n_addr = 0;
    for (; src->h_aliases && src->h_aliases[n_alias]; n_alias++) {
        total += strlen(src->h_aliases[n_alias]) + 1;
    }
    for (; src->h_addr_list && src->h_addr_list[n_addr]; n_addr++) {
        total += src->h_length;
    }
    dst.strings.assign(total, '\0');
    dst.aliases.assign(n_alias + 1, nullptr);
    dst.addrs.assign(n_addr + 1, nullptr);

    // reserved up front, so the pointers below stay valid
    char *p = &dst.strings[0];
    size_t len = strlen(src->h_name) + 1;
    memcpy(p, src->h_name, len);
    dst.ent.h_name = p;
    p += len;
    for (size_t i = 0; i < n_alias; i++) {
        len = strlen(src->h_aliases[i]) + 1;
        memcpy(p, src->h_aliases[i], len);
        dst.aliases[i] = p;
        p += len;
    }
    for (size_t i = 0; i < n_addr; i++) {
        memcpy(p, src->h_addr_list[i], src->h_length);
        dst.addrs[i] = p;
        p += src->h_length;
    }
    dst.ent.h_aliases = dst.aliases.data();
    dst.ent.h_addrtype = src->h_addrtype;
    dst.ent.h_length = src->h_length;
    dst.ent.h_addr_list = dst.addrs.data();
}
}  // namespace

hostent *swoole_coroutine_gethostbyname(const char *name) {
    auto *copy_ptr = new HostEntCopy();
    HostEntCopy &copy = *copy_ptr;
    bool found = false;
    int _tmp_h_errno = 0;
    async([&]() {
#ifdef __linux__
        // glibc/musl gethostbyname() returns one buffer shared by all threads and is unlocked before we copy it,
        // so use the reentrant version (GNU signature, available in both).
        hostent storage, *ent = nullptr;
        std::vector<char> buf(1024);
        int rc;
        while ((rc = gethostbyname_r(name, &storage, buf.data(), buf.size(), &ent, &_tmp_h_errno)) == ERANGE) {
            buf.resize(buf.size() * 2);
        }
        if (rc == 0 && ent) {
            copy_hostent(ent, copy);
            found = true;
        }
#else
        // On macOS, BSD and Windows, gethostbyname() is thread-safe: the result lives in thread-local storage
        // (per-thread buffer in the libc / Winsock), so copying it in this same AIO thread cannot race with others.
        hostent *ent = gethostbyname(name);
        if (ent) {
            copy_hostent(ent, copy);
            found = true;
        }
        _tmp_h_errno = h_errno;
#endif
    });
#ifdef _WIN32
    // On Windows, h_errno is a macro that expands to a function call, not an lvalue
    // We cannot assign to it, so skip the assignment
#else
    h_errno = _tmp_h_errno;
#endif
    // The result stays valid until the calling coroutine exits.
    // The same function releases the result, whether the task runs or is dropped.
    const swoole::Cleanup release = [](void *data) { delete static_cast<HostEntCopy *>(data); };
    swoole_coroutine_defer(release, copy_ptr, release);
    return found ? &copy.ent : nullptr;
}

int swoole_coroutine_open(const char *pathname, int flags, mode_t mode) {
    if (sw_unlikely(is_no_coro())) {
        return open(pathname, flags, mode);
    }

#ifdef _WIN32
    return Iocp::open_file(pathname, flags, mode);
#else
#ifdef SW_USE_ASYNC
    int ret = -1;
    async([&]() { ret = open(pathname, flags, mode); });
    return ret;
#else
    return Iouring::open(pathname, flags, mode);
#endif
#endif
}

int swoole_coroutine_close(int sockfd) {
    if (sw_unlikely(is_no_coro())) {
        // Without a coroutine the wrapper cannot drain I/O, but it must not outlive the descriptor.
        detach_socket((swSocketFd) sockfd);
        return close(sockfd);
    }

    auto socket = get_socket((swSocketFd) sockfd);
    if (socket != nullptr) {
        // Keep the entry available while close() wakes coroutines with pending I/O.
        bool closed = socket->close([](CoSocket *closing) {
            std::unique_lock<std::mutex> _lock(socket_map_lock);
            auto entry = socket_map.find(closing->get_fd());
            if (entry != socket_map.end() && entry->second.get() == closing) {
                socket_map.erase(entry);
            }
        });
        return closed ? 0 : -1;
    }

#ifdef SW_USE_IOCP_FILE
    return Iocp::close_file(sockfd);
#elif defined(SW_USE_ASYNC)
    int ret = -1;
    async([&]() { ret = close(sockfd); });
    return ret;
#else
    return Iouring::close(sockfd);
#endif
}

ssize_t swoole_coroutine_read(int sockfd, void *buf, size_t count) {
    if (sw_unlikely(is_no_coro())) {
        return read(sockfd, buf, count);
    }

    auto socket = get_socket(sockfd);
    if (socket != nullptr) {
        return socket->read(buf, count);
    }

#ifdef SW_USE_IOCP_FILE
    return Iocp::read_file(sockfd, buf, count);
#elif defined(SW_USE_ASYNC)
    ssize_t ret = -1;
    NetSocket sock = {};
    sock.fd = sockfd;
    sock.nonblock = 1;
    sock.read_timeout = -1;
    async([&]() { ret = sock.read_sync(buf, count); });
    return ret;
#else
    return Iouring::read(sockfd, buf, count);
#endif
}

ssize_t swoole_coroutine_write(int sockfd, const void *buf, size_t count) {
    if (sw_unlikely(is_no_coro())) {
        return write(sockfd, buf, count);
    }

    auto socket = get_socket(sockfd);
    if (socket != nullptr) {
        return socket->write(buf, count);
    }

#ifdef SW_USE_IOCP_FILE
    return Iocp::write_file(sockfd, buf, count);
#elif defined(SW_USE_ASYNC)
    ssize_t ret = -1;
    NetSocket sock = {};
    sock.fd = sockfd;
    sock.nonblock = 1;
    sock.write_timeout = -1;
    async([&]() { ret = sock.write_sync(buf, count); });
    return ret;
#else
    return Iouring::write(sockfd, buf, count);
#endif
}

int swoole_coroutine_fstat(int fd, struct stat *statbuf) {
    if (sw_unlikely(is_no_coro())) {
        return fstat(fd, statbuf);
    }

#if defined(SW_USE_ASYNC) || !defined(HAVE_IOURING_STATX)
    int ret = -1;
    async([&]() { ret = fstat(fd, statbuf); });
    return ret;
#else
    return Iouring::fstat(fd, statbuf);
#endif
}

int swoole_coroutine_stat(const char *path, struct stat *statbuf) {
    if (sw_unlikely(is_no_coro())) {
        return stat(path, statbuf);
    }

#if defined(SW_USE_ASYNC) || !defined(HAVE_IOURING_STATX)
    int ret = -1;
    async([&]() { ret = stat(path, statbuf); });
    return ret;
#else
    return Iouring::stat(path, statbuf);
#endif
}

int swoole_coroutine_lstat(const char *path, struct stat *statbuf) {
    if (sw_unlikely(is_no_coro())) {
        return lstat(path, statbuf);
    }

#if defined(SW_USE_ASYNC) || !defined(HAVE_IOURING_STATX)
    int ret = -1;
    async([&]() { ret = lstat(path, statbuf); });
    return ret;
#else
    return Iouring::lstat(path, statbuf);
#endif
}

int swoole_coroutine_unlink(const char *pathname) {
    if (sw_unlikely(is_no_coro())) {
        return unlink(pathname);
    }

#ifdef SW_USE_ASYNC
    int ret = -1;
    async([&]() { ret = unlink(pathname); });
    return ret;
#else
    return Iouring::unlink(pathname);
#endif
}

int swoole_coroutine_mkdir(const char *pathname, mode_t mode) {
    if (sw_unlikely(is_no_coro())) {
#ifdef _WIN32
        return mkdir(pathname);
#else
        return mkdir(pathname, mode);
#endif
    }

#ifdef SW_USE_ASYNC
    int ret = -1;
#ifdef _WIN32
    async([&]() { ret = mkdir(pathname); });
#else
    async([&]() { ret = mkdir(pathname, mode); });
#endif
    return ret;
#else
    return Iouring::mkdir(pathname, mode);
#endif
}

int swoole_coroutine_rmdir(const char *pathname) {
    if (sw_unlikely(is_no_coro())) {
        return rmdir(pathname);
    }

#ifdef SW_USE_ASYNC
    int ret = -1;
    async([&]() { ret = rmdir(pathname); });
    return ret;
#else
    return Iouring::rmdir(pathname);
#endif
}

int swoole_coroutine_rename(const char *oldpath, const char *newpath) {
    if (sw_unlikely(is_no_coro())) {
        return rename(oldpath, newpath);
    }

#ifdef SW_USE_ASYNC
    int ret = -1;
    async([&]() { ret = rename(oldpath, newpath); });
    return ret;
#else
    return Iouring::rename(oldpath, newpath);
#endif
}

int swoole_coroutine_fsync(int fd) {
    if (sw_unlikely(is_no_coro())) {
        return sw_fsync(fd);
    }

#ifdef SW_USE_ASYNC
    int ret = -1;
    async([&]() { ret = sw_fsync(fd); });
    return ret;
#else
    return Iouring::fsync(fd);
#endif
}

int swoole_coroutine_fdatasync(int fd) {
    if (sw_unlikely(is_no_coro())) {
#ifdef HAVE_FDATASYNC
        return fdatasync(fd);
#else
        return sw_fsync(fd);
#endif
    }

#ifdef SW_USE_ASYNC
    int ret = -1;
#ifdef HAVE_FDATASYNC
    async([&]() { ret = fdatasync(fd); });
#else
    async([&]() { ret = sw_fsync(fd); });
#endif
    return ret;
#else
    return Iouring::fdatasync(fd);
#endif
}

int swoole_coroutine_ftruncate(int fd, int64_t length) {
    if (sw_unlikely(is_no_coro())) {
        return sw_ftruncate(fd, length);
    }

#if defined(SW_USE_ASYNC) || !defined(HAVE_IOURING_FTRUNCATE)
    int ret = -1;
    async([&]() { ret = sw_ftruncate(fd, length); });
    return ret;
#else
    return Iouring::ftruncate(fd, length);
#endif
}

int64_t swoole_coroutine_lseek(int fd, int64_t offset, int whence) {
    if (sw_unlikely(is_no_coro())) {
        return sw_lseek(fd, offset, whence);
    }

    int64_t ret = -1;
    async([&]() { ret = sw_lseek(fd, offset, whence); });
    return ret;
}

ssize_t swoole_coroutine_readlink(const char *pathname, char *buf, size_t len) {
    if (sw_unlikely(is_no_coro())) {
#ifdef _WIN32
        errno = ENOSYS;
        return -1;
#else
        return readlink(pathname, buf, len);
#endif
    }

    ssize_t ret = -1;
#ifdef _WIN32
    errno = ENOSYS;
    ret = -1;
#else
    async([&]() { ret = readlink(pathname, buf, len); });
#endif
    return ret;
}

int swoole_coroutine_statvfs(const char *path, struct statvfs *buf) {
    if (sw_unlikely(is_no_coro())) {
#ifdef _WIN32
        errno = ENOSYS;
        return -1;
#else
        return statvfs(path, buf);
#endif
    }

    int ret = -1;
#ifdef _WIN32
    errno = ENOSYS;
    ret = -1;
#else
    async([&]() { ret = statvfs(path, buf); });
#endif
    return ret;
}

int swoole_coroutine_access(const char *pathname, int mode) {
    if (sw_unlikely(is_no_coro())) {
        return sw_access(pathname, mode);
    }

    int ret = -1;
    async([&]() { ret = sw_access(pathname, mode); });
    return ret;
}
SW_EXTERN_C_END
