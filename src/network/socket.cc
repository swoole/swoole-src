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

#include "swoole_socket.h"
#include "swoole_signal.h"
#include "swoole_util.h"
#include "swoole_string.h"
#include "swoole_timer.h"
#include "swoole_reactor.h"
#ifdef _WIN32
#include "swoole_iocp.h"
#endif

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>
#include <memory>
#include <stdexcept>

namespace swoole {
namespace network {

double Socket::default_dns_timeout = SW_SOCKET_DEFAULT_DNS_TIMEOUT;
double Socket::default_connect_timeout = SW_SOCKET_DEFAULT_CONNECT_TIMEOUT;
double Socket::default_read_timeout = SW_SOCKET_DEFAULT_READ_TIMEOUT;
double Socket::default_write_timeout = SW_SOCKET_DEFAULT_WRITE_TIMEOUT;
uint32_t Socket::default_buffer_size = SW_SOCKET_BUFFER_SIZE;

IOVector::IOVector(const iovec *_iov, int _iovcnt) {
    if (sw_unlikely(_iovcnt < 0)) {
        throw std::invalid_argument("iovec count must not be negative");
    }
    iov = _iovcnt <= inline_capacity ? inline_iov : new iovec[static_cast<size_t>(_iovcnt) * 2];
    iov_iterator = iov + _iovcnt;
    count = remain_count = _iovcnt;

    if (_iovcnt > 0) {
        memcpy(iov, _iov, sizeof(*_iov) * _iovcnt);
        memcpy(iov_iterator, _iov, sizeof(*_iov) * _iovcnt);
    }
}

IOVector::~IOVector() {
    if (count > inline_capacity) {
        delete[] iov;
    }
}

size_t IOVector::gather(char *buf, size_t capacity) const {
    size_t total = 0;
    int n = 0;
    while (n < remain_count && iov_iterator[n].iov_len <= capacity - total) {
        total += iov_iterator[n].iov_len;
        n++;
    }
    if (n < 2) {
        return 0;
    }
    size_t offset = 0;
    SW_LOOP_N(n) {
        if (iov_iterator[i].iov_len > 0) {
            memcpy(buf + offset, iov_iterator[i].iov_base, iov_iterator[i].iov_len);
            offset += iov_iterator[i].iov_len;
        }
    }
    return total;
}

void IOVector::update_iterator(ssize_t _n) {
    size_t total_bytes = 0;
    size_t _offset_bytes = 0;
    int _index = 0;

    if (_n <= 0 || remain_count == 0) {
        return;
    }

    SW_LOOP_N(remain_count) {
        total_bytes += iov_iterator[i].iov_len;
        if (static_cast<ssize_t>(total_bytes) >= _n) {
            _offset_bytes = iov_iterator[i].iov_len - (total_bytes - _n);
            _index = i;

            if (_offset_bytes == iov_iterator[i].iov_len) {
                _index++;
                _offset_bytes = 0;
            }
            // update remain_count, index, offset_bytes
            remain_count -= _index;
            index += _index;
            // The progress inside the current element only accumulates while the iterator stays on it.
            offset_bytes = _index > 0 ? 0 : offset_bytes;
            offset_bytes += _offset_bytes;
            if (remain_count == 0) {
                // iov should not be modified, prevent valgrind from checking for invalid read
                return;
            }
            iov_iterator += _index;
            iov_iterator->iov_base = static_cast<char *>(iov_iterator->iov_base) + _offset_bytes;
            iov_iterator->iov_len = iov_iterator->iov_len - _offset_bytes;

            return;
        }
    }

    // represents the length of _n greater than total_bytes
    abort();
}

static bool check_sendfile_parameters(const File *file, off_t begin, size_t length, off_t *end) {
    auto filename = file->get_path().c_str();
    if (!file->ready()) {
        swoole_sys_warning("open('%s') failed", filename);
        return false;
    }

    FileStatus file_stat;
    if (!file->stat(&file_stat)) {
        swoole_sys_warning("fstat('%s') failed", filename);
        return false;
    }

    if (file_stat.st_size == 0) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_FILE_EMPTY, "cannot send empty file '%s'", filename);
        return false;
    }

    if (begin < 0 || begin > file_stat.st_size || length > static_cast<size_t>(file_stat.st_size - begin)) {
        swoole_error_log(
            SW_LOG_WARNING, SW_ERROR_INVALID_PARAMS, "length[%zu] or offset[%ld] is invalid", length, (long) begin);
        return false;
    }

    *end = length == 0 ? file_stat.st_size : begin + static_cast<off_t>(length);
    return true;
}

static size_t get_sendfile_chunk_size(off_t begin, off_t end) {
    size_t real_length = end - begin;
    return real_length > SW_SENDFILE_CHUNK_SIZE ? SW_SENDFILE_CHUNK_SIZE : real_length;
}

int Socket::what_event_want(int default_event) const {
    if (ssl && (ssl_want_write || ssl_want_read)) {
        return ssl_want_write ? SW_EVENT_WRITE : SW_EVENT_READ;
    }
    return default_event;
}

#define CHECK_RETURN_VALUE(rv, be_zero_return)                                                                         \
    if (rv < 0) {                                                                                                      \
        if (sw_errno() == EINTR || catch_error(sw_errno()) == SW_WAIT) {                                               \
            return SW_CONTINUE;                                                                                        \
        }                                                                                                              \
        swoole_set_last_error(sw_errno());                                                                             \
        return SW_ERROR;                                                                                               \
    } else if (rv == 0) {                                                                                              \
        return be_zero_return;                                                                                         \
    }

bool Socket::wait_for(const std::function<ReturnCode()> &fn, int event, int timeout_msec) {
    double deadline = 0;
    if (timeout_msec > 0) {
        deadline = microtime() + msec2sec(timeout_msec);
    }

    if (!nonblock) {
        set_nonblock();
    }

    if (ssl) {
        ssl_clear_error();
    }

    while (true) {
        switch (fn()) {
        case SW_ERROR:
            return false;
        case SW_READY:
            return true;
        case SW_CONTINUE:
            /**
             * The ENOBUFS error indicates that the operating system currently lacks sufficient available memory,
             * requiring waiting for the kernel to reclaim memory. Event listening for writes is also ineffective—the
             * only recourse is to sleep for 10 milliseconds while awaiting kernel memory recovery.
             */
            if (has_kernel_nobufs()) {
                if (timeout_msec > 0 && microtime() >= deadline) {
                    swoole_set_last_error(ETIMEDOUT);
                    sw_set_errno(ETIMEDOUT);
                    return false;
                }
                sw_usleep(10 * 1000);
                continue;
            }
            break;
        default:
            break;
        }

        int current_timeout_msec = timeout_msec;
        if (timeout_msec > 0) {
            double remaining = deadline - microtime();
            if (remaining <= 0) {
                swoole_set_last_error(ETIMEDOUT);
                sw_set_errno(ETIMEDOUT);
                return false;
            }
            current_timeout_msec = sec2msec(remaining);
            swoole_trace_log(SW_TRACE_CLIENT, "timeout_ms=%d", current_timeout_msec);
        }

        auto rv = wait_event(current_timeout_msec, what_event_want(event));
        if (rv == SW_ERR && ((sw_errno() == EINTR && dont_restart) || sw_errno() != EINTR)) {
            return false;
        }
    }

    return false;
}

int Socket::sendfile_sync(const char *filename, off_t offset, size_t length) {
    off_t end;
    File file(filename, O_RDONLY);

    if (!check_sendfile_parameters(&file, offset, length, &end)) {
        return SW_ERR;
    }

    const auto start = offset;
    auto corked = false;
    if (end - offset > SW_SOCKET_CORK_MIN_SIZE) {
        corked = cork();
    }

    auto rv = wait_for(
        [this, &file, &offset, end]() {
            size_t sent_bytes = get_sendfile_chunk_size(offset, end);
            ssize_t n = sendfile(file, &offset, sent_bytes);
            CHECK_RETURN_VALUE(n, SW_ERROR);
            return offset < end ? SW_CONTINUE : SW_READY;
        },
        SW_EVENT_WRITE,
        sec2msec(write_timeout));

    if (corked) {
        uncork();
    }

    total_send_bytes += offset - start;
    return rv ? SW_OK : SW_ERR;
}

ssize_t Socket::writev_sync(const struct iovec *iov, size_t iovcnt) {
    IOVector io_vector(iov, static_cast<int>(iovcnt));
    size_t bytes = 0;

    auto rv = wait_for(
        [this, &bytes, &io_vector]() {
            if (io_vector.get_remain_count() == 0) {
                return SW_READY;
            }
            ssize_t n = writev(&io_vector);
            CHECK_RETURN_VALUE(n, SW_READY);
            bytes += n;
            // A short write must be completed, otherwise the peer receives a truncated record.
            return io_vector.get_remain_count() > 0 ? SW_CONTINUE : SW_READY;
        },
        SW_EVENT_WRITE,
        sec2msec(write_timeout));

    return rv ? static_cast<ssize_t>(bytes) : -1;
}

swReturnCode Socket::connect_async(const Address &sa) {
    recv_eof = 0;
    set_nonblock();
    while (true) {
        auto ret = connect(sa);
        if (ret < 0) {
            if (sw_errno() == EINTR) {
                continue;
            }
            swoole_set_last_error(sw_errno());
            // Winsock reports a pending nonblocking connect as WSAEWOULDBLOCK.
#ifdef _WIN32
            if (sw_errno() == EAGAIN) {
                return SW_WAIT;
            }
#endif
            return sw_errno() == EINPROGRESS ? SW_WAIT : SW_ERROR;
        }
        break;
    }
    return SW_READY;
}

int Socket::connect_sync(const Address &sa) {
    auto rc = connect_async(sa);
    if (rc != SW_WAIT) {
        return rc == SW_READY ? SW_OK : SW_ERR;
    }
    double timeout = connect_timeout;
    if (wait_event(timeout > 0 ? sec2msec(timeout) : timeout, SW_EVENT_WRITE) < 0) {
        swoole_set_last_error(ETIMEDOUT);
        return SW_ERR;
    }
    int err;
    socklen_t len = sizeof(err);
    int ret = get_option(SOL_SOCKET, SO_ERROR, &err, &len);
    if (ret < 0) {
        swoole_set_last_error(sw_errno());
        return SW_ERR;
    }
    if (err != 0) {
        swoole_set_last_error(err);
        return SW_ERR;
    }
    set_block();
    return SW_OK;
}

/**
 * clear socket buffer.
 */
void Socket::clean() const {
    char buf[2048];
    while (::recv(fd, buf, sizeof(buf), MSG_DONTWAIT) > 0) {
    };
}

/**
 * Wait socket can read or write.
 */
int Socket::wait_event(int timeout_ms, int _events) const {
    pollfd event;
    event.fd = fd;
    event.events = translate_events_to_poll(_events);

    if (timeout_ms < 0) {
        timeout_ms = -1;
    }

    while (true) {
        int ret = poll(&event, 1, timeout_ms);
        if (ret == 0) {
            swoole_set_last_error(SW_ERROR_SOCKET_POLL_TIMEOUT);
            sw_set_errno(EAGAIN);
            return SW_ERR;
        }
        if (ret < 0) {
            if (sw_errno() != EINTR) {
                swoole_set_last_error(sw_errno());
                return SW_ERR;
            }
            if (dont_restart) {
                swoole_set_last_error(sw_errno());
                return SW_ERR;
            }
            swoole_signal_dispatch();
            continue;
        }
        return SW_OK;
    }

    return SW_OK;
}

ssize_t Socket::send_sync(const void *_data, size_t _len, int flags) {
    ssize_t bytes = 0;

    auto rv = wait_for(
        [this, _data, _len, flags, &bytes]() {
            ssize_t n = send((char *) _data + bytes, _len - bytes, flags);
            CHECK_RETURN_VALUE(n, SW_READY);
            bytes += n;
            return bytes == (ssize_t) _len ? SW_READY : SW_CONTINUE;
        },
        SW_EVENT_WRITE,
        sec2msec(write_timeout));

    return rv ? bytes : -1;
}

ssize_t Socket::recv_sync(void *_data, size_t _len, int flags) {
    ssize_t bytes = 0;

    auto rv = wait_for(
        [this, _data, _len, flags, &bytes]() {
            /**
             * In non-blocking mode, the MSG_WAITALL flag must be cleared. Otherwise, receiving a small amount of data
             * may cause the poll listener to return 1 for readable events, yet the recv operation returns -1 with errno
             * set to EAGAIN, resulting in an infinite loop.
             */
            ssize_t n = recv((char *) _data + bytes, _len - bytes, flags & ~MSG_WAITALL);
            CHECK_RETURN_VALUE(n, SW_READY);
            bytes += n;
            if (flags & MSG_WAITALL) {
                return bytes == (ssize_t) _len ? SW_READY : SW_CONTINUE;
            } else {
                return SW_READY;
            }
        },
        SW_EVENT_READ,
        sec2msec(read_timeout));

    return rv ? bytes : -1;
}

Socket *Socket::accept() {
    auto socket = std::make_unique<Socket>();
    socket->removed = 1;
    socket->socket_type = socket_type;
    socket->info.len = sizeof(socket->info);
#ifdef HAVE_ACCEPT4
    int flags = SOCK_CLOEXEC;
    if (nonblock) {
        flags |= SOCK_NONBLOCK;
    }
    socket->fd = (swSocketFd)::accept4(fd, reinterpret_cast<sockaddr *>(&socket->info.addr), &socket->info.len, flags);
#else
    socket->fd = (swSocketFd)::accept(fd, (struct sockaddr *) &socket->info.addr, &socket->info.len);
    if (socket->fd != SW_BAD_SOCKET) {
        socket->set_fd_option(nonblock, 1);
    }
#endif
    if (socket->fd == SW_BAD_SOCKET) {
        return nullptr;
    }
    socket->info.type = socket_type;
    socket->nonblock = nonblock;
    socket->cloexec = 1;
    return socket.release();
}

ssize_t Socket::sendto_sync(const Address &sa, const void *_buf, size_t _n, int flags) {
    ssize_t bytes = 0;

    auto rv = wait_for(
        [this, &sa, _buf, _n, flags, &bytes]() {
            ssize_t n = sendto(sa, _buf, _n, flags);
            CHECK_RETURN_VALUE(n, SW_READY);
            bytes = n;
            return SW_READY;
        },
        SW_EVENT_WRITE,
        sec2msec(write_timeout));

    return rv ? bytes : -1;
}

ssize_t Socket::recvfrom(char *buf, size_t len, int flags, sockaddr *addr, socklen_t *addr_len) const {
    ssize_t n = 0;
    SW_LOOP_N(SW_SOCKET_RETRY_COUNT) {
        n = ::recvfrom(fd, buf, len, flags, addr, addr_len);
        if (n < 0 && sw_errno() == EINTR) {
            continue;
        }
        break;
    }
    return n;
}

ssize_t Socket::recvfrom_sync(char *buf, size_t len, int flags, Address *sa) {
    sa->len = sizeof(sa->addr);
    return recvfrom_sync(buf, len, flags, &sa->addr.ss, &sa->len);
}

ssize_t Socket::recvfrom_sync(char *buf, size_t len, int flags, sockaddr *addr, socklen_t *addr_len) {
    ssize_t bytes = 0;

    auto rv = wait_for(
        [this, buf, len, flags, addr, addr_len, &bytes]() {
            ssize_t n = recvfrom(buf, len, flags, addr, addr_len);
            CHECK_RETURN_VALUE(n, SW_READY);
            bytes = n;
            return SW_READY;
        },
        SW_EVENT_READ,
        sec2msec(read_timeout));

    return rv ? bytes : -1;
}

void Socket::unlink_unix_path() {
#ifndef _WIN32
    if (!unix_path || unix_path->owner_pid != swoole_get_pid() || fd == SW_BAD_SOCKET) {
        return;
    }
    // Some callers release the pathname before the reactor closes the descriptor.
    auto owned = std::move(unix_path);
    struct stat st;
    if (::lstat(owned->path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode) && st.st_dev == owned->device &&
        st.st_ino == owned->inode) {
        ::unlink(owned->path.c_str());
    }
#endif
}

void Socket::close_fd() {
    if (fd == SW_BAD_SOCKET) {
        return;
    }
    if (is_local()) {
        unlink_unix_path();
    }
#ifdef _WIN32
    int result = Iocp::close(fd);
#else
    int result = sw_close_socket(fd);
#endif
    if (result != 0) {
        swoole_sys_warning("close(%d) failed", (int) fd);
    }
    fd = SW_BAD_SOCKET;
}

static void socket_free_defer(void *ptr) {
    auto *sock = static_cast<Socket *>(ptr);
    sock->close_fd();
    delete sock;
}

void Socket::free() {
    if (recv_timer) {
        swoole_timer_del(recv_timer);
    }
    if (send_timer) {
        swoole_timer_del(send_timer);
    }

    delete in_buffer;
    delete out_buffer;

    if (swoole_event_is_available()) {
        if (fd != -1 && !removed) {
            swoole_event_del(this);
        }
        sw_reactor()->defer(socket_free_defer, this, socket_free_defer);
    } else {
        socket_free_defer(this);
    }
}

int Socket::get_name() {
    info.len = sizeof(info.addr);
    if (getsockname(fd, &info.addr.ss, &info.len) < 0) {
        return -1;
    }
    info.type = socket_type;
    return 0;
}

int Socket::get_peer_name(Address *sa) const {
    sa->len = sizeof(sa->addr);
    sa->type = socket_type;
    if (::getpeername(fd, &sa->addr.ss, &sa->len) != 0) {
        return SW_ERR;
    }
    return SW_OK;
}

int Socket::set_tcp_nopush(int nopush) {
#ifdef TCP_CORK
    if (set_option(IPPROTO_TCP, TCP_CORK, nopush) == SW_ERR) {
        return -1;
    } else {
        tcp_nopush = nopush;
        return 0;
    }
#else
    return -1;
#endif
}

int Socket::bind(const std::string &_host, int port) {
    Address addr;
    if (!addr.assign(socket_type, _host, port, false)) {
        return SW_ERR;
    }
    return bind(addr);
}

#ifndef _WIN32
static std::unique_ptr<Socket::UnixPath> capture_unix_path(const sockaddr_un *addr, socklen_t len) {
    const size_t offset = offsetof(sockaddr_un, sun_path);
    if (len <= offset || !addr->sun_path[0]) {
        return nullptr;  // Unnamed and abstract sockets have no filesystem entry.
    }
    const size_t size = std::min<size_t>(len - offset, sizeof(addr->sun_path));
    std::string path(addr->sun_path, strnlen(addr->sun_path, size));
    // The descriptor and its filesystem entry can have different inode numbers.
    struct stat st;
    if (::lstat(path.c_str(), &st) < 0 || !S_ISSOCK(st.st_mode)) {
        return nullptr;
    }
    // getsockname() keeps a relative name even if the process later changes directory.
    if (path.front() != '/') {
        char resolved[PATH_MAX];
        if (!::realpath(path.c_str(), resolved)) {
            return nullptr;
        }
        path = resolved;
    }
    return std::make_unique<Socket::UnixPath>(
        Socket::UnixPath{std::move(path), st.st_dev, st.st_ino, swoole_get_pid()});
}
#endif

int Socket::bind(const struct sockaddr *sa, socklen_t len) {
    if (::bind(fd, sa, len) < 0) {
        return SW_ERR;
    }
    bound = 1;
#ifndef _WIN32
    // A pathname bind creates the socket exclusively. An existing entry makes bind fail.
    if (is_local()) {
        unix_path = capture_unix_path(reinterpret_cast<const sockaddr_un *>(sa), len);
    }
#endif
    return SW_OK;
}

int Socket::listen(int backlog) {
    if (::listen(fd, backlog <= 0 ? SW_BACKLOG : backlog) < 0) {
        return SW_ERR;
    }
    listened = 1;
    return SW_OK;
}

bool Socket::set_buffer_size(uint32_t _buffer_size) const {
    return set_send_buffer_size(_buffer_size) && set_recv_buffer_size(_buffer_size);
}

bool Socket::set_recv_buffer_size(uint32_t _buffer_size) const {
    return set_option(SOL_SOCKET, SO_RCVBUF, _buffer_size) == 0;
}

bool Socket::set_send_buffer_size(uint32_t _buffer_size) const {
    return set_option(SOL_SOCKET, SO_SNDBUF, _buffer_size) == 0;
}

bool Socket::check_liveness() {
    char buf;
    sw_set_errno(0);
    ssize_t retval = peek(&buf, sizeof(buf), MSG_DONTWAIT);
    return !(retval == 0 || (retval < 0 && catch_read_error(sw_errno()) == SW_CLOSE));
}

bool Socket::set_tcp_nodelay(int nodelay) {
    if (set_option(IPPROTO_TCP, TCP_NODELAY, nodelay) == SW_ERR) {
        return false;
    } else {
        tcp_nodelay = nodelay;
        return true;
    }
}

bool Socket::cork() {
    if (tcp_nopush) {
        return false;
    }
#ifdef TCP_CORK
    if (set_tcp_nopush(1) < 0) {
        swoole_sys_warning("set_tcp_nopush(fd=%d, ON) failed", fd);
        return false;
    }
#endif
    // Need to turn off tcp nodelay when using nopush
    if (tcp_nodelay && !set_tcp_nodelay(0)) {
        swoole_sys_warning("set_tcp_nodelay(fd=%d, OFF) failed", fd);
    }
    return true;
}

bool Socket::uncork() {
    if (!tcp_nopush) {
        return false;
    }
#ifdef TCP_CORK
    if (set_tcp_nopush(0) < 0) {
        swoole_sys_warning("set_tcp_nopush(fd=%d, OFF) failed", fd);
        return false;
    }
#endif
    // Restore tcp_nodelay setting
    if (enable_tcp_nodelay && tcp_nodelay == 0 && !set_tcp_nodelay(1)) {
        swoole_sys_warning("set_tcp_nodelay(fd=%d, ON) failed", fd);
        return false;
    }
    return true;
}

Socket *Socket::dup() const {
    auto copy = std::make_unique<Socket>();
    swSocketFd new_fd = sw_dup(fd);
    if (new_fd == SW_BAD_SOCKET) {
        return nullptr;
    }
    copy->fd = new_fd;
    copy->fd_type = fd_type;
    copy->socket_type = socket_type;
    copy->removed = 1;
    copy->nonblock = nonblock;
    // dup() clears FD_CLOEXEC on POSIX; the new descriptor's metadata must reflect that.
    copy->cloexec = 0;
    copy->enable_tcp_nodelay = enable_tcp_nodelay;
    copy->tcp_nodelay = tcp_nodelay;
    copy->tcp_nopush = tcp_nopush;
    copy->listened = listened;
    copy->direct_send = direct_send;
    copy->dont_restart = dont_restart;
    copy->buffer_size = buffer_size;
    copy->chunk_size = chunk_size;
    copy->info = info;
    copy->dns_timeout = dns_timeout;
    copy->connect_timeout = connect_timeout;
    copy->read_timeout = read_timeout;
    copy->write_timeout = write_timeout;
    return copy.release();
}

static bool _set_timeout(swSocketFd fd, int type, double timeout) {
#ifdef _WIN32
    const double milliseconds = std::ceil(timeout * 1000);
    if (!(milliseconds >= 0 && milliseconds <= std::numeric_limits<DWORD>::max())) {
        sw_set_errno(EINVAL);
        return false;
    }
    const auto timeo = static_cast<DWORD>(milliseconds);
#else
    timeval timeo;
    timeo.tv_sec = (int) timeout;
    timeo.tv_usec = (int) ((timeout - timeo.tv_sec) * 1000 * 1000);
#endif
    int ret = setsockopt(fd, SOL_SOCKET, type, (const char *) &timeo, sizeof(timeo));
    if (ret < 0) {
        swoole_sys_warning("setsockopt(SO_SNDTIMEO, %s) failed", type == SO_SNDTIMEO ? "SEND" : "RECV");
        return false;
    } else {
        return true;
    }
}

static bool _fcntl_set_option(int sock, int nonblock, int cloexec) {
#ifdef _WIN32
    // On Windows, use ioctlsocket for non-blocking mode
    if (nonblock >= 0) {
        u_long mode = nonblock ? 1 : 0;
        if (ioctlsocket(sock, FIONBIO, &mode) != 0) {
            swoole_sys_warning("ioctlsocket(%d, FIONBIO, %d) failed", sock, nonblock);
            return false;
        }
    }
    // CLOEXEC is not applicable on Windows (HANDLE inheritance is controlled differently)
    (void) cloexec;
#else
    int opts, ret;

    if (nonblock >= 0) {
        do {
            opts = fcntl(sock, F_GETFL);
        } while (opts < 0 && errno == EINTR);

        if (opts < 0) {
            swoole_sys_warning("fcntl(%d, GETFL) failed", sock);
            return false;
        }

        if (nonblock) {
            opts = opts | O_NONBLOCK;
        } else {
            opts = opts & ~O_NONBLOCK;
        }

        do {
            ret = fcntl(sock, F_SETFL, opts);
        } while (ret < 0 && errno == EINTR);

        if (ret < 0) {
            swoole_sys_warning("fcntl(%d, SETFL, opts) failed", sock);
            return false;
        }
    }

#ifdef FD_CLOEXEC
    if (cloexec >= 0) {
        do {
            opts = fcntl(sock, F_GETFD);
        } while (opts < 0 && errno == EINTR);

        if (opts < 0) {
            swoole_sys_warning("fcntl(%d, GETFD) failed", sock);
            return false;
        }

        if (cloexec) {
            opts = opts | FD_CLOEXEC;
        } else {
            opts = opts & ~FD_CLOEXEC;
        }

        do {
            ret = fcntl(sock, F_SETFD, opts);
        } while (ret < 0 && errno == EINTR);

        if (ret < 0) {
            swoole_sys_warning("fcntl(%d, SETFD, opts) failed", sock);
            return false;
        }
    }
#endif
#endif

    return true;
}

bool Socket::set_fd_option(int _nonblock, int _cloexec) {
    if (_fcntl_set_option(fd, _nonblock, _cloexec)) {
        nonblock = _nonblock;
        cloexec = _cloexec;
        return true;
    } else {
        return false;
    }
}

void Socket::set_timeout(double timeout, int type) {
    if (timeout == 0) {
        return;
    }
    if (type & SW_TIMEOUT_DNS) {
        dns_timeout = timeout;
    }
    if (type & SW_TIMEOUT_CONNECT) {
        connect_timeout = timeout;
    }
    if (type & SW_TIMEOUT_READ) {
        read_timeout = timeout;
    }
    if (type & SW_TIMEOUT_WRITE) {
        write_timeout = timeout;
    }
}

double Socket::get_timeout(TimeoutType type) const {
    SW_ASSERT_1BYTE(type);
    if (type == SW_TIMEOUT_DNS) {
        return dns_timeout;
    } else if (type == SW_TIMEOUT_CONNECT) {
        return connect_timeout;
    } else if (type == SW_TIMEOUT_READ) {
        return read_timeout;
    } else if (type == SW_TIMEOUT_WRITE) {
        return write_timeout;
    } else {
        assert(0);
        return -1;
    }
}

bool Socket::has_timedout() const {
    return sw_errno() == EAGAIN || sw_errno() == ETIMEDOUT || swoole_get_last_error() == SW_ERROR_SOCKET_POLL_TIMEOUT;
}

bool Socket::has_kernel_nobufs() {
    return std::exchange(kernel_nobufs, 0);
}

bool Socket::set_kernel_read_timeout(double timeout) {
    if (_set_timeout(fd, SO_RCVTIMEO, timeout)) {
        read_timeout = timeout;
        return true;
    } else {
        return false;
    }
}

bool Socket::set_kernel_write_timeout(double timeout) {
    if (_set_timeout(fd, SO_SNDTIMEO, timeout)) {
        write_timeout = timeout;
        return true;
    } else {
        return false;
    }
}

int Socket::handle_sendfile() {
    Buffer *buffer = out_buffer;
    BufferChunk *chunk = buffer->front();
    auto *task = (SendfileRequest *) chunk->value.ptr;

    if (task->corked == 0) {
        if (task->end - task->begin > SW_SOCKET_CORK_MIN_SIZE) {
            task->corked = cork() ? 1 : -1;
        } else {
            task->corked = -1;
        }
    }

    size_t sendn = get_sendfile_chunk_size(task->begin, task->end);
    // A zero-length request has nothing to send, and FreeBSD's sendfile() would read to the end of the file.
    ssize_t rv = sendn == 0 ? 0 : sendfile(task->get_file(), &task->begin, sendn);

    swoole_trace("rv=%ld|begin=%ld|sendn=%lu|end=%lu", rv, (long) task->begin, sendn, task->end);

    if (rv < 0) {
        switch (catch_write_error(sw_errno())) {
        case SW_CLOSE:
            close_wait = 1;
            return SW_ERR;
        case SW_WAIT:
            send_wait = 1;
            return SW_ERR;
        default: {
            const int error = sw_errno();
            if (error == EINTR) {
                return SW_OK;
            }
            // The rest of the file can't be sent, so close instead of sending later data after a gap.
            swoole_sys_warning("sendfile(%s, %ld, %zu) failed", task->get_filename(), (long) task->begin, sendn);
            sw_set_errno(error);
            close_wait = 1;
            return SW_ERR;
        }
        }
    } else if (rv == 0 && sendn > 0) {
        // The file ended before the requested range, e.g. it was truncated after the transfer started.
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_SYSTEM_CALL_FAIL,
                         "sendfile(%s, %ld, %zu) reached the end of the file",
                         task->get_filename(),
                         (long) task->begin,
                         sendn);
        sw_set_errno(EIO);
        close_wait = 1;
        return SW_ERR;
    } else if (rv > 0 && (send_timer || recv_timer)) {
        last_sent_time = time<std::chrono::milliseconds>(true);
    }

    // sendfile completed
    if (task->begin == task->end) {
        if (task->corked == 1) {
            uncork();
            task->corked = 0;
        }
        buffer->pop();
    }

    return SW_OK;
}

/**
 * send buffer to client
 */
static inline void record_sent_bytes(Socket *socket, size_t bytes) {
    socket->total_send_bytes += bytes;
    if (socket->send_timer || socket->recv_timer) {
        // Server idle tracking also uses the receive timer for send-only traffic.
        socket->last_sent_time = time<std::chrono::milliseconds>(true);
    }
}

int Socket::handle_send() {
    Buffer *buffer = out_buffer;
    BufferChunk *chunk = buffer->front();
    uint32_t sendn = chunk->length - chunk->offset;

    if (sendn == 0) {
        buffer->pop();
        return SW_OK;
    }

    constexpr size_t max_batch_count = 16;
    constexpr size_t max_batch_bytes = 64 * 1024;
    iovec vectors[max_batch_count];
    size_t count = 0;
    // This queue can also contain datagram IPC records. Only ordinary streams may gather several chunks into one write.
    if (is_stream() && buffer->count() > 1) {
        if (!ssl) {
            if (sendn < max_batch_bytes) {
                count = buffer->peek_iov(vectors, max_batch_count, max_batch_bytes);
            }
        } else {
            // Small chunks go out as one TLS record instead of one record each. A retry after WANT_READ/WANT_WRITE
            // must present the same plaintext length, so it gathers exactly the span that was attempted before.
            const size_t limit = ssl_write_span ? ssl_write_span : SW_SSL_BUFFER_SIZE;
            if (sendn < limit) {
                count = buffer->peek_iov(vectors, max_batch_count, limit);
            }
        }
    }

    ssize_t ret;
    char tls_buffer[SW_SSL_BUFFER_SIZE];
    if (count > 1 && ssl) {
        size_t offset = 0;
        for (size_t i = 0; i < count; ++i) {
            memcpy(tls_buffer + offset, vectors[i].iov_base, vectors[i].iov_len);
            offset += vectors[i].iov_len;
        }
        sendn = offset;
        ret = send(tls_buffer, sendn, 0);
    } else if (count > 1) {
        sendn = 0;
        for (size_t i = 0; i < count; ++i) {
            sendn += vectors[i].iov_len;
        }
        do {
            ret = writev(vectors, count);
        } while (ret < 0 && sw_errno() == EINTR && !dont_restart);
        if (ret > 0) {
            record_sent_bytes(this, ret);
        }
    } else {
        ret = send(chunk->value.str + chunk->offset, sendn, 0);
    }
    if (ret < 0) {
        const int error = sw_errno();
        switch (catch_write_error(error)) {
        case SW_CLOSE:
            close_wait = 1;
            return SW_ERR;
        case SW_WAIT:
            send_wait = 1;
            ssl_write_span = ssl ? sendn : 0;
            return SW_ERR;
        default:
            if (error == EINTR) {
                return SW_OK;
            }
            // The chunk can never be sent; keeping it queued would make the writable callback spin forever.
            swoole_sys_warning("send to fd[%d] failed", fd);
            sw_set_errno(error);
            close_wait = 1;
            return SW_ERR;
        }
    }
    ssl_write_span = 0;
    // Consume the successful prefix once, preserving offsets when a short write ends
    // inside a chunk. Control chunks remain queued until all earlier bytes are sent.
    size_t remaining = ret;
    while (remaining > 0) {
        chunk = buffer->front();
        const size_t available = chunk->length - chunk->offset;
        if (remaining < available) {
            chunk->offset += remaining;
            break;
        }
        remaining -= available;
        buffer->pop();
    }
    if (ret < sendn) {
        send_wait = 1;
        return SW_ERR;
    }
    return SW_OK;
}

SendfileRequest::~SendfileRequest() {
    if (delete_file) {
        // Close before unlink so the handle is released first, which Windows requires.
        file.close();
        ::unlink(file.get_path().c_str());
    }
}

static void Socket_sendfile_destructor(BufferChunk *chunk) {
    auto *task = static_cast<SendfileRequest *>(chunk->value.ptr);
    delete task;
}

ssize_t Socket::sendfile(const File &fp, off_t *offset, size_t length) {
    if (ssl) {
        return ssl_sendfile(fp, offset, length);
    } else {
        return swoole_sendfile(fd, fp.get_fd(), offset, length);
    }
}

int Socket::sendfile_async(const char *filename, off_t offset, size_t length, bool delete_file) {
    auto task = std::make_unique<SendfileRequest>(filename, offset, delete_file);

    if (!check_sendfile_parameters(&task->file, offset, length, &task->end)) {
        return SW_ERR;
    }

    if (out_buffer == nullptr) {
        out_buffer = new Buffer(SW_SEND_BUFFER_SIZE);
    }

    BufferChunk *chunk = out_buffer->alloc(BufferChunk::TYPE_SENDFILE, 0);
    chunk->value.ptr = task.release();
    chunk->destroy = Socket_sendfile_destructor;

    return SW_OK;
}

int Socket::sendfile_async(const std::shared_ptr<File> &file, off_t offset, size_t length) {
    if (!file || !file->ready() || offset < 0 || length == 0 ||
        length > static_cast<uint64_t>(std::numeric_limits<off_t>::max() - offset)) {
        errno = EINVAL;
        return SW_ERR;
    }
    auto task = std::make_unique<SendfileRequest>(file, offset, length);
    if (!out_buffer) {
        out_buffer = new Buffer(SW_SEND_BUFFER_SIZE);
    }
    auto *chunk = out_buffer->alloc(BufferChunk::TYPE_SENDFILE, 0);
    chunk->value.ptr = task.release();
    chunk->destroy = Socket_sendfile_destructor;
    return SW_OK;
}

ssize_t Socket::recv(void *_buf, size_t _n, int _flags) {
    ssize_t total_bytes = 0;

    do {
        if (ssl) {
            ssize_t retval = 0;
            while (static_cast<size_t>(total_bytes) < _n) {
                retval = ssl_recv(static_cast<char *>(_buf) + total_bytes, _n - total_bytes);
                if (retval <= 0) {
                    if (total_bytes == 0) {
                        total_bytes = retval;
                    }
                    break;
                } else {
                    total_bytes += retval;
                    if (!(nonblock || (_flags & MSG_WAITALL))) {
                        break;
                    }
                }
            }
        } else {
            total_bytes = ::recv(fd, static_cast<char *>(_buf), _n, _flags);
        }
    } while (total_bytes < 0 && (sw_errno() == EINTR && !dont_restart));

    if (total_bytes > 0) {
        total_recv_bytes += total_bytes;
        if (recv_timer) {
            last_received_time = time<std::chrono::milliseconds>(true);
        }
    }

    if (is_stream() && _n > 0 && total_bytes == 0) {
        recv_eof = 1;
    }

    // The POLLHUP event is triggered, but Socket::recv returns EAGAIN
    if (total_bytes < 0 && catch_read_error(sw_errno()) == SW_WAIT && event_hup) {
        total_bytes = 0;
    }

    swoole_trace_log(SW_TRACE_SOCKET, "recv %ld/%ld bytes, errno=%d", total_bytes, _n, sw_errno());

    return total_bytes;
}

ssize_t Socket::send(const void *_buf, size_t _n, int _flags) {
    ssize_t retval;

    do {
        if (ssl) {
            retval = ssl_send(_buf, _n);
        } else {
            retval = ::send(fd, static_cast<const char *>(_buf), _n, _flags);
        }
    } while (retval < 0 && (sw_errno() == EINTR && !dont_restart));

    if (retval > 0) {
        record_sent_bytes(this, retval);
    }

    swoole_trace_log(SW_TRACE_SOCKET, "send %ld/%ld bytes, errno=%d", retval, _n, sw_errno());

    return retval;
}

ssize_t Socket::send_async(const void *_buf, size_t _n) {
    if (!swoole_event_is_available()) {
        return send_sync(_buf, _n, 0);
    } else {
        return swoole_event_write(this, _buf, _n);
    }
}

ssize_t Socket::read_sync(void *_buf, size_t _len) {
    ssize_t bytes = 0;

    auto rv = wait_for(
        [this, _buf, _len, &bytes]() {
            ssize_t n = read((char *) _buf + bytes, _len - bytes);
            CHECK_RETURN_VALUE(n, SW_READY);
            bytes += n;
            return SW_READY;
        },
        SW_EVENT_READ,
        sec2msec(read_timeout));

    return rv ? bytes : -1;
}

ssize_t Socket::write_sync(const void *_buf, size_t _len) {
    ssize_t bytes = 0;

    auto rv = wait_for(
        [this, _buf, _len, &bytes]() {
            ssize_t n = write((char *) _buf + bytes, _len - bytes);
            CHECK_RETURN_VALUE(n, SW_READY);
            bytes += n;
            return SW_READY;
        },
        SW_EVENT_WRITE,
        sec2msec(write_timeout));

    return rv ? bytes : -1;
}

ssize_t Socket::readv(IOVector *io_vector) {
    ssize_t retval;

    do {
        if (ssl) {
            retval = ssl_readv(io_vector);
        } else {
            retval = ::sw_readv(fd, io_vector->get_iterator(), io_vector->get_remain_count());
            io_vector->update_iterator(retval);
        }
    } while (retval < 0 && sw_errno() == EINTR);

    return retval;
}

ssize_t Socket::writev(IOVector *io_vector) {
    ssize_t retval;

    do {
        if (ssl) {
            retval = ssl_writev(io_vector);
        } else {
            retval = writev(io_vector->get_iterator(), io_vector->get_remain_count());
            io_vector->update_iterator(retval);
        }
    } while (retval < 0 && sw_errno() == EINTR);

    return retval;
}

ssize_t Socket::peek(void *_buf, size_t _n, int _flags) const {
    ssize_t retval;
    _flags |= MSG_PEEK;
    do {
        if (ssl) {
            retval = SSL_peek(ssl, _buf, _n);
        } else {
            retval = ::recv(fd, static_cast<char *>(_buf), _n, _flags);
        }
    } while (retval < 0 && sw_errno() == EINTR);

    swoole_trace_log(SW_TRACE_SOCKET, "peek %ld/%ld bytes, errno=%d", retval, _n, sw_errno());

    return retval;
}

int Socket::catch_error(const int err) {
    switch (err) {
    case EFAULT:
        abort();
        return SW_ERROR;
    case EBADF:
    case ENOENT:
        return SW_INVALID;
    case ECONNRESET:
    case ECONNABORTED:
    case EPIPE:
    case ENOTCONN:
    case ETIMEDOUT:
    case ECONNREFUSED:
    case ENETDOWN:
    case ENETUNREACH:
    case EHOSTDOWN:
    case EHOSTUNREACH:
    case SW_ERROR_SSL_BAD_CLIENT:
    case SW_ERROR_SSL_RESET:
        return SW_CLOSE;
    case EAGAIN:
#if EAGAIN != EWOULDBLOCK
    case EWOULDBLOCK:
#endif
    case 0:
        return SW_WAIT;
    case ENOBUFS:
        kernel_nobufs = true;
        return SW_WAIT;
    default:
        return SW_ERROR;
    }
}

SocketType Socket::convert_to_type(const int domain, const int type) {
    if (domain == AF_INET && type == SOCK_STREAM) {
        return SW_SOCK_TCP;
    } else if (domain == AF_INET6 && type == SOCK_STREAM) {
        return SW_SOCK_TCP6;
#ifndef _WIN32
    } else if (domain == AF_UNIX && type == SOCK_STREAM) {
        return SW_SOCK_UNIX_STREAM;
#endif
    } else if (domain == AF_INET && type == SOCK_DGRAM) {
        return SW_SOCK_UDP;
    } else if (domain == AF_INET6 && type == SOCK_DGRAM) {
        return SW_SOCK_UDP6;
#ifndef _WIN32
    } else if (domain == AF_UNIX && type == SOCK_DGRAM) {
        return SW_SOCK_UNIX_DGRAM;
#endif
    } else if (domain == AF_INET && type == SOCK_RAW) {
        return SW_SOCK_RAW;
    } else if (domain == AF_INET6 && type == SOCK_RAW) {
        return SW_SOCK_RAW6;
    } else {
        return SW_SOCK_RAW;
    }
}

SocketType Socket::convert_to_type(std::string &host) {
    if (host.compare(0, 6, "unix:/", 0, 6) == 0) {
        host = host.substr(sizeof("unix:") - 1);
        host.erase(0, host.find_first_not_of('/') - 1);
#ifndef _WIN32
        return SW_SOCK_UNIX_STREAM;
#else
        return SW_SOCK_TCP;
#endif
    }
    if (host.find(':') != std::string::npos) {
        return SW_SOCK_TCP6;
    }
    return SW_SOCK_TCP;
}

int Socket::get_domain_and_type(SocketType type, int *sock_domain, int *sock_type) {
    switch (type) {
    case SW_SOCK_TCP6:
        *sock_domain = AF_INET6;
        *sock_type = SOCK_STREAM;
        break;
#ifndef _WIN32
    case SW_SOCK_UNIX_STREAM:
        *sock_domain = AF_UNIX;
        *sock_type = SOCK_STREAM;
        break;
#endif
    case SW_SOCK_UDP:
        *sock_domain = AF_INET;
        *sock_type = SOCK_DGRAM;
        break;
    case SW_SOCK_UDP6:
        *sock_domain = AF_INET6;
        *sock_type = SOCK_DGRAM;
        break;
#ifndef _WIN32
    case SW_SOCK_UNIX_DGRAM:
        *sock_domain = AF_UNIX;
        *sock_type = SOCK_DGRAM;
        break;
#endif
    case SW_SOCK_TCP:
        *sock_domain = AF_INET;
        *sock_type = SOCK_STREAM;
        break;
    case SW_SOCK_RAW:
        *sock_domain = AF_INET;
        *sock_type = SOCK_RAW;
        break;
    case SW_SOCK_RAW6:
        *sock_domain = AF_INET6;
        *sock_type = SOCK_RAW;
        break;
    default:
        return SW_ERR;
    }

    return SW_OK;
}

#ifndef X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT
static int ssl_check_name(const char *name, ASN1_STRING *pattern) {
    char *s, *end;
    size_t slen, plen;

    s = (char *) name;
    slen = strlen(name);

    uchar *p = ASN1_STRING_data(pattern);
    plen = ASN1_STRING_length(pattern);

    if (swoole_strcaseeq(s, slen, (char *) p, plen)) {
        return SW_OK;
    }

    if (plen > 2 && p[0] == '*' && p[1] == '.') {
        plen -= 1;
        p += 1;

        end = s + slen;
        s = swoole_strlchr(s, end, '.');

        if (s == nullptr) {
            return SW_ERR;
        }

        slen = end - s;

        if (swoole_strcaseeq(s, slen, (char *) p, plen)) {
            return SW_OK;
        }
    }
    return SW_ERR;
}
#endif

bool Socket::ssl_check_host(const char *tls_host_name, bool strict) const {
    X509 *cert = ssl_get_peer_certificate();
    if (cert == nullptr) {
        return false;
    }
#ifdef X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT
    /* X509_check_host() is only available in OpenSSL 1.0.2+ */
    const bool is_ip = Address::verify_ip(AF_INET, tls_host_name) || Address::verify_ip(AF_INET6, tls_host_name);
    if ((strict && is_ip ? X509_check_ip_asc(cert, tls_host_name, 0)
                         : X509_check_host(cert, tls_host_name, strlen(tls_host_name), 0, nullptr)) != 1) {
        // Like ext/openssl, accept a subject CN equal to the address when the certificate has no subjectAltName.
        if (strict && is_ip && X509_get_ext_by_NID(cert, NID_subject_alt_name, -1) < 0) {
            char cn[256];
            int len = X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName, cn, sizeof(cn));
            if (len > 0 && (size_t) len == strlen(tls_host_name) && strcasecmp(cn, tls_host_name) == 0) {
                goto _found;
            }
        }
        swoole_warning("X509_check_host(): no match");
        goto _failed;
    }
    goto _found;
#else
    int n, i;
    X509_NAME *sname;
    ASN1_STRING *str;
    X509_NAME_ENTRY *entry;
    GENERAL_NAME *altname;
    STACK_OF(GENERAL_NAME) * altnames;

    /*
     * As per RFC6125 and RFC2818, we check subjectAltName extension,
     * and if it's not present - commonName in Subject is checked.
     */
    altnames = (STACK_OF(GENERAL_NAME) *) X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr);

    if (altnames) {
        n = sk_GENERAL_NAME_num(altnames);

        for (i = 0; i < n; i++) {
            altname = sk_GENERAL_NAME_value(altnames, i);

            if (altname->type != GEN_DNS) {
                continue;
            }

            str = altname->d.dNSName;
            swoole_trace("SSL subjectAltName: \"%.*s\"", ASN1_STRING_length(str), ASN1_STRING_data(str));

            if (ssl_check_name(tls_host_name, str) == SW_OK) {
                swoole_trace("SSL subjectAltName: match");
                GENERAL_NAMES_free(altnames);
                goto _found;
            }
        }

        swoole_trace("SSL subjectAltName: no match");
        GENERAL_NAMES_free(altnames);
        goto _failed;
    }

    /*
     * If there is no subjectAltName extension, check commonName
     * in Subject.  While RFC2818 requires to only check "most specific"
     * CN, both Apache and OpenSSL check all CNs, and so do we.
     */
    sname = X509_get_subject_name(cert);

    if (sname == nullptr) {
        goto _failed;
    }

    i = -1;
    for (;;) {
        i = X509_NAME_get_index_by_NID(sname, NID_commonName, i);

        if (i < 0) {
            break;
        }

        entry = X509_NAME_get_entry(sname, i);
        str = X509_NAME_ENTRY_get_data(entry);

        swoole_trace("SSL commonName: \"%.*s\"", ASN1_STRING_length(str), ASN1_STRING_data(str));

        if (ssl_check_name(tls_host_name, str) == SW_OK) {
            swoole_trace("SSL commonName: match");
            goto _found;
        }
    }
    swoole_trace("SSL commonName: no match");
#endif

_failed:
    X509_free(cert);
    return false;

_found:
    X509_free(cert);
    return true;
}

bool Socket::ssl_verify(bool allow_self_signed) const {
    long err = SSL_get_verify_result(ssl);
    switch (err) {
    case X509_V_OK:
        break;
    case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
        if (allow_self_signed) {
            break;
        } else {
            swoole_error_log(
                SW_LOG_NOTICE, SW_ERROR_SSL_VERIFY_FAILED, "self signed certificate from fd#%d is not allowed", fd);
            return false;
        }
    default:
        swoole_error_log(SW_LOG_NOTICE,
                         SW_ERROR_SSL_VERIFY_FAILED,
                         "can not verify peer from fd#%d with error#%ld: %s",
                         fd,
                         err,
                         X509_verify_cert_error_string(err));
        return false;
    }

    return true;
}

X509 *Socket::ssl_get_peer_certificate() const {
    if (!ssl) {
        return nullptr;
    }
    return SSL_get_peer_certificate(ssl);
}

STACK_OF(X509) * Socket::ssl_get_peer_cert_chain() const {
    if (!ssl) {
        return nullptr;
    }
    return SSL_get_peer_cert_chain(ssl);
}

static int _ssl_read_x509_file(X509 *cert, char *buffer, size_t length) {
    BIO *bio = BIO_new(BIO_s_mem());
    ON_SCOPE_EXIT {
        BIO_free(bio);
    };

    if (bio == nullptr) {
        swoole_warning("BIO_new() failed");
        return -1;
    }

    if (PEM_write_bio_X509(bio, cert) == 0) {
        swoole_warning("PEM_write_bio_X509() failed");
        return -1;
    }

    int len = BIO_pending(bio);
    if (len < 0 || len > static_cast<int>(length)) {
        swoole_warning("certificate length[%d] is too big", len);
        return -1;
    }
    return BIO_read(bio, buffer, len);
}

std::vector<std::string> Socket::ssl_get_peer_cert_chain(int limit) const {
    std::vector<std::string> list;
    STACK_OF(X509) *chain = ssl_get_peer_cert_chain();
    if (chain == nullptr) {
        return list;
    }
    auto n = sk_X509_num(chain);

#ifdef OPENSSL_IS_BORINGSSL
    n = std::min((int) n, limit);
#else
    n = std::min(n, limit);
#endif

    SW_LOOP_N(n) {
        X509 *cert = sk_X509_value(chain, i);
        auto rv = _ssl_read_x509_file(cert, sw_tg_buffer()->str, sw_tg_buffer()->size);
        if (rv > 0) {
            list.emplace_back(sw_tg_buffer()->str, rv);
        }
    }
    return list;
}

bool Socket::ssl_get_peer_certificate(String *buf) const {
    int n = ssl_get_peer_certificate(buf->str, buf->size);
    if (n < 0) {
        return false;
    } else {
        buf->length = n;
        return true;
    }
}

int Socket::ssl_get_peer_certificate(char *buffer, size_t length) const {
    X509 *cert = ssl_get_peer_certificate();
    if (cert == nullptr) {
        return SW_ERR;
    }
    ON_SCOPE_EXIT {
        if (cert) {
            X509_free(cert);
        }
    };
    return _ssl_read_x509_file(cert, buffer, length);
}

const char *Socket::ssl_get_error_reason(int *reason) {
    ulong_t error = ERR_get_error();
    if (reason) {
        *reason = ERR_GET_REASON(error);
    }
    return ERR_reason_error_string(error);
}

ReturnCode Socket::ssl_accept() {
    ssl_clear_error();

    int n = SSL_accept(ssl);
    /**
     * The TLS/SSL handshake was successfully completed
     */
    if (n == 1) {
        ssl_state = SW_SSL_STATE_READY;
#if OPENSSL_VERSION_NUMBER < 0x10100000L
#ifdef SSL3_FLAGS_NO_RENEGOTIATE_CIPHERS
        if (ssl->s3) {
            ssl->s3->flags |= SSL3_FLAGS_NO_RENEGOTIATE_CIPHERS;
        }
#endif
#endif
        return SW_READY;
    }
    /**
     * The TLS/SSL handshake was not successful but was shutdown.
     */
    else if (n == 0) {
        return SW_ERROR;
    }

    long err = SSL_get_error(ssl, n);
    if (err == SSL_ERROR_WANT_READ) {
        ssl_want_read = 1;
        ssl_want_write = 0;
        return SW_WAIT;
    } else if (err == SSL_ERROR_WANT_WRITE) {
        ssl_want_read = 0;
        ssl_want_write = 1;
        return SW_WAIT;
    } else if (err == SSL_ERROR_SSL) {
        int reason;
        const char *error_string = ssl_get_error_reason(&reason);
        swoole_warning("bad SSL client[%s:%d], reason=%d, error_string=%s",
                       info.get_addr(),
                       info.get_port(),
                       reason,
                       error_string);
        return SW_ERROR;
    } else if (err == SSL_ERROR_SYSCALL) {
#ifdef SW_SUPPORT_DTLS
        if (dtls && sw_errno() == 0) {
            ssl_want_read = 1;
            return SW_WAIT;
        }
#endif
        return SW_ERROR;
    }
    swoole_warning("SSL_do_handshake() failed. Error: %s[%ld|%d]", strerror(sw_errno()), err, sw_errno());
    return SW_ERROR;
}

int Socket::ssl_connect() {
    ssl_clear_error();

    int n = SSL_connect(ssl);
    if (n == 1) {
        ssl_state = SW_SSL_STATE_READY;

#ifdef SW_LOG_TRACE_OPEN
        const char *ssl_version = SSL_get_version(ssl);
        const char *ssl_cipher = SSL_get_cipher_name(ssl);
        swoole_trace_log(SW_TRACE_SSL, "connected (%s %s)", ssl_version, ssl_cipher);
#endif

        return SW_OK;
    }

    long err = SSL_get_error(ssl, n);
    if (err == SSL_ERROR_WANT_READ) {
        ssl_want_read = 1;
        ssl_want_write = 0;
        ssl_state = SW_SSL_STATE_WAIT_STREAM;
        return SW_OK;
    } else if (err == SSL_ERROR_WANT_WRITE) {
        ssl_want_read = 0;
        ssl_want_write = 1;
        ssl_state = SW_SSL_STATE_WAIT_STREAM;
        return SW_OK;
    } else if (err == SSL_ERROR_ZERO_RETURN) {
        swoole_debug("SSL_connect(fd=%d) closed", fd);
        swoole_set_last_error(SW_ERROR_SSL_RESET);
        return SW_ERR;
    } else if (err == SSL_ERROR_SYSCALL) {
        if (n) {
            swoole_set_last_error(sw_errno());
            return SW_ERR;
        }
    } else {
        swoole_set_last_error(SW_ERROR_SSL_HANDSHAKE_FAILED);
    }

    ulong_t err_code = ERR_get_error();
    char error_buf[512];
    ERR_error_string_n(err_code, error_buf, sizeof(error_buf));
    swoole_notice("ssl_connect(fd=%d) to server[%s:%d] failed. Error: %s[%ld|%d]",
                  fd,
                  info.get_addr(),
                  info.get_port(),
                  error_buf,
                  err,
                  ERR_GET_REASON(err_code));

    return SW_ERR;
}

ssize_t Socket::ssl_sendfile(const File &fp, off_t *_offset, size_t _size) {
    char buf[SW_BUFFER_SIZE_BIG];
    ssize_t readn = _size > sizeof(buf) ? sizeof(buf) : _size;

    ssize_t n = fp.pread(buf, readn, *_offset);
    if (n > 0) {
        ssize_t ret = ssl_send(buf, n);
        if (ret < 0) {
            if (catch_write_error(sw_errno()) == SW_ERROR) {
                swoole_sys_warning("write() failed");
            }
        } else {
            *_offset += ret;
        }
        swoole_trace_log(SW_TRACE_REACTOR, "fd=%d, readn=%ld, n=%ld, ret=%ld", fd, readn, n, ret);
        return ret;
    } else if (n == 0) {
        return 0;
    } else {
        swoole_sys_warning("pread() failed");
        return SW_ERR;
    }
}

bool Socket::ssl_shutdown() {
    if (ssl_closed_) {
        return false;
    }
    if (SSL_in_init(ssl)) {
        return false;
    }
    /**
     * If the peer close first, local should be set to quiet mode and do not send any data,
     * otherwise the peer will send RST segment.
     */
    if (ssl_quiet_shutdown) {
        SSL_set_quiet_shutdown(ssl, 1);
    }

    // Without SSL_SENT_SHUTDOWN, SSL_shutdown() sends close_notify so that the peer can tell a complete close from a
    // truncated stream. SSL_RECEIVED_SHUTDOWN keeps it from waiting for the peer's reply.
    int mode = SSL_get_shutdown(ssl);
    SSL_set_shutdown(ssl, mode | SSL_RECEIVED_SHUTDOWN | (ssl_quiet_shutdown ? SSL_SENT_SHUTDOWN : 0));

    int n = SSL_shutdown(ssl);
    ssl_closed_ = 1;
    swoole_trace("SSL_shutdown: %d", n);

    int sslerr = 0;
    /* before 0.9.8m SSL_shutdown() returned 0 instead of -1 on errors */
    if (n != 1 && ERR_peek_error()) {
        sslerr = SSL_get_error(ssl, n);
        swoole_trace("SSL_get_error: %d", sslerr);
    }
    // A close_notify that cannot be sent right now (full buffer, peer gone) is dropped, the connection is closing.
    if (sslerr == SSL_ERROR_WANT_WRITE || sslerr == SSL_ERROR_WANT_READ || sslerr == SSL_ERROR_SYSCALL) {
        ERR_clear_error();
        return false;
    }

    if (!(n == 1 || sslerr == 0 || sslerr == SSL_ERROR_ZERO_RETURN)) {
        int reason;
        const char *error_string = ssl_get_error_reason(&reason);
        swoole_warning("SSL_shutdown() failed, reason=%d, error_string=%s", reason, error_string);
        return false;
    }

    return true;
}

void Socket::ssl_close() {
    /*
     * OpenSSL 1.0.2f complains if SSL_shutdown() is called during
     * an SSL handshake, while previous versions always return 0.
     * Avoid calling SSL_shutdown() if handshake wasn't completed.
     */
    if (!ssl_closed_) {
        ssl_shutdown();
    }
    SSL_free(ssl);
    ssl = nullptr;
}

void Socket::ssl_catch_error() const {
    int level = SW_LOG_NOTICE;
    int reason = ERR_GET_REASON(ERR_peek_error());

#if 0
    /* handshake failures */
    switch (reason)
    {
    case SSL_R_BAD_CHANGE_CIPHER_SPEC: /*  103 */
    case SSL_R_BLOCK_CIPHER_PAD_IS_WRONG: /*  129 */
    case SSL_R_DIGEST_CHECK_FAILED: /*  149 */
    case SSL_R_ERROR_IN_RECEIVED_CIPHER_LIST: /*  151 */
    case SSL_R_EXCESSIVE_MESSAGE_SIZE: /*  152 */
    case SSL_R_LENGTH_MISMATCH:/*  159 */
    case SSL_R_NO_CIPHERS_PASSED:/*  182 */
    case SSL_R_NO_CIPHERS_SPECIFIED:/*  183 */
    case SSL_R_NO_COMPRESSION_SPECIFIED: /*  187 */
    case SSL_R_NO_SHARED_CIPHER:/*  193 */
    case SSL_R_RECORD_LENGTH_MISMATCH: /*  213 */
#ifdef SSL_R_PARSE_TLSEXT
    case SSL_R_PARSE_TLSEXT:/*  227 */
#endif
    case SSL_R_UNEXPECTED_MESSAGE:/*  244 */
    case SSL_R_UNEXPECTED_RECORD:/*  245 */
    case SSL_R_UNKNOWN_ALERT_TYPE: /*  246 */
    case SSL_R_UNKNOWN_PROTOCOL:/*  252 */
    case SSL_R_WRONG_VERSION_NUMBER:/*  267 */
    case SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC: /*  281 */
#ifdef SSL_R_RENEGOTIATE_EXT_TOO_LONG
    case SSL_R_RENEGOTIATE_EXT_TOO_LONG:/*  335 */
    case SSL_R_RENEGOTIATION_ENCODING_ERR:/*  336 */
    case SSL_R_RENEGOTIATION_MISMATCH:/*  337 */
#endif
#ifdef SSL_R_UNSAFE_LEGACY_RENEGOTIATION_DISABLED
    case SSL_R_UNSAFE_LEGACY_RENEGOTIATION_DISABLED: /*  338 */
#endif
#ifdef SSL_R_SCSV_RECEIVED_WHEN_RENEGOTIATING
    case SSL_R_SCSV_RECEIVED_WHEN_RENEGOTIATING:/*  345 */
#endif
#ifdef SSL_R_INAPPROPRIATE_FALLBACK
    case SSL_R_INAPPROPRIATE_FALLBACK: /*  373 */
#endif
    case 1000:/* SSL_R_SSLV3_ALERT_CLOSE_NOTIFY */
    case SSL_R_SSLV3_ALERT_UNEXPECTED_MESSAGE:/* 1010 */
    case SSL_R_SSLV3_ALERT_BAD_RECORD_MAC:/* 1020 */
    case SSL_R_TLSV1_ALERT_DECRYPTION_FAILED:/* 1021 */
    case SSL_R_TLSV1_ALERT_RECORD_OVERFLOW:/* 1022 */
    case SSL_R_SSLV3_ALERT_DECOMPRESSION_FAILURE:/* 1030 */
    case SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE:/* 1040 */
    case SSL_R_SSLV3_ALERT_NO_CERTIFICATE:/* 1041 */
    case SSL_R_SSLV3_ALERT_BAD_CERTIFICATE:/* 1042 */
    case SSL_R_SSLV3_ALERT_UNSUPPORTED_CERTIFICATE: /* 1043 */
    case SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED:/* 1044 */
    case SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED:/* 1045 */
    case SSL_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN:/* 1046 */
    case SSL_R_SSLV3_ALERT_ILLEGAL_PARAMETER:/* 1047 */
    case SSL_R_TLSV1_ALERT_UNKNOWN_CA:/* 1048 */
    case SSL_R_TLSV1_ALERT_ACCESS_DENIED:/* 1049 */
    case SSL_R_TLSV1_ALERT_DECODE_ERROR:/* 1050 */
    case SSL_R_TLSV1_ALERT_DECRYPT_ERROR:/* 1051 */
    case SSL_R_TLSV1_ALERT_EXPORT_RESTRICTION:/* 1060 */
    case SSL_R_TLSV1_ALERT_PROTOCOL_VERSION:/* 1070 */
    case SSL_R_TLSV1_ALERT_INSUFFICIENT_SECURITY:/* 1071 */
    case SSL_R_TLSV1_ALERT_INTERNAL_ERROR:/* 1080 */
    case SSL_R_TLSV1_ALERT_USER_CANCELLED:/* 1090 */
    case SSL_R_TLSV1_ALERT_NO_RENEGOTIATION: /* 1100 */
        level = SW_LOG_WARNING;
        break;
#endif

    swoole_error_log(level,
                     SW_ERROR_SSL_BAD_PROTOCOL,
                     "SSL connection#%d[%s:%d] protocol error[%d]",
                     fd,
                     info.get_addr(),
                     info.get_port(),
                     reason);
}

ssize_t Socket::ssl_recv(void *_buf, size_t _n) {
    ssl_clear_error();

    int n = SSL_read(ssl, _buf, _n);
    if (n < 0) {
        int _errno = SSL_get_error(ssl, n);
        switch (_errno) {
        case SSL_ERROR_WANT_READ:
            ssl_want_read = 1;
            sw_set_errno(EAGAIN);
            return SW_ERR;

        case SSL_ERROR_WANT_WRITE:
            ssl_want_write = 1;
            sw_set_errno(EAGAIN);
            return SW_ERR;

        case SSL_ERROR_SYSCALL:
            return sw_errno() == 0 ? 0 : SW_ERR;

        case SSL_ERROR_SSL:
            ssl_catch_error();
            sw_set_errno(SW_ERROR_SSL_BAD_CLIENT);
            return SW_ERR;

        default:
            break;
        }
    }
    return n;
}

ssize_t Socket::ssl_send(const void *_buf, size_t _n) {
    ssl_clear_error();

#ifdef SW_SUPPORT_DTLS
    if (dtls && chunk_size && _n > chunk_size) {
        _n = chunk_size;
    }
#endif

    int n = SSL_write(ssl, _buf, _n);
    if (n <= 0 && _n > 0) {
        int _errno = SSL_get_error(ssl, n);
        switch (_errno) {
        case SSL_ERROR_WANT_READ:
            ssl_want_read = 1;
            sw_set_errno(EAGAIN);
            return SW_ERR;

        case SSL_ERROR_WANT_WRITE:
            ssl_want_write = 1;
            sw_set_errno(EAGAIN);
            return SW_ERR;

        case SSL_ERROR_ZERO_RETURN:
        case SSL_ERROR_SYSCALL:
            sw_set_errno(SW_ERROR_SSL_RESET);
            return SW_ERR;

        case SSL_ERROR_SSL:
            ssl_catch_error();
            sw_set_errno(SW_ERROR_SSL_BAD_CLIENT);
            return SW_ERR;

        default:
            sw_set_errno(SW_ERROR_SSL_RESET);
            return SW_ERR;
        }
    }
    return n;
}

ssize_t Socket::ssl_readv(IOVector *io_vector) {
    ssize_t retval, total_bytes = 0;

    do {
        retval = ssl_recv(io_vector->get_iterator()->iov_base, io_vector->get_iterator()->iov_len);
        total_bytes += retval > 0 ? retval : 0;
        io_vector->update_iterator(retval);
    } while (retval > 0 && io_vector->get_remain_count() > 0);

    return total_bytes > 0 ? total_bytes : retval;
}

ssize_t Socket::ssl_writev(IOVector *io_vector) {
    ssize_t retval, total_bytes = 0;
    char gathered[SW_SSL_BUFFER_SIZE];

    do {
        // A retry after WANT_READ/WANT_WRITE gathers the same bytes again, because the iterator has not moved.
        const size_t gathered_bytes = io_vector->gather(gathered, sizeof(gathered));
        if (gathered_bytes > 0) {
            retval = ssl_send(gathered, gathered_bytes);
        } else {
            retval = ssl_send(io_vector->get_iterator()->iov_base, io_vector->get_iterator()->iov_len);
        }
        total_bytes += retval > 0 ? retval : 0;
        io_vector->update_iterator(retval);
    } while (retval > 0 && io_vector->get_remain_count() > 0);

    return total_bytes > 0 ? total_bytes : retval;
}

int Socket::ssl_create(SSLContext *ssl_context, int _flags) {
    ssl_clear_error();

    ssl = SSL_new(ssl_context->get_context());
    if (ssl == nullptr) {
        swoole_warning("SSL_new() failed");
        return SW_ERR;
    }
    if (!SSL_set_fd(ssl, fd)) {
        ulong_t err = ERR_peek_error();
        swoole_warning("SSL_set_fd() failed. Error: %s[%lu]", ERR_reason_error_string(err), err);
        return SW_ERR;
    }
    if (_flags & SW_SSL_CLIENT) {
        SSL_set_connect_state(ssl);
    } else if (_flags & SW_SSL_SERVER) {
        SSL_set_accept_state(ssl);
    }
#ifdef SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER
    // Gathered writes are retried from a rebuilt buffer with the same content and length.
    SSL_set_mode(ssl, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
#endif
    ssl_write_span = 0;
    if (SSL_set_ex_data(ssl, swoole_ssl_get_ex_connection_index(), this) == 0) {
        swoole_warning("SSL_set_ex_data() failed");
        return SW_ERR;
    }

#ifdef OPENSSL_IS_BORINGSSL
    SSL_set_enable_ech_grease(ssl, ssl_context->grease);
#endif

    ssl_state = 0;
    return SW_OK;
}
}  // namespace network

using network::Socket;

Socket *make_socket(SocketType type, FdType fd_type, int flags) {
    int sock_domain;
    int sock_type;

    if (Socket::get_domain_and_type(type, &sock_domain, &sock_type) < 0) {
        swoole_warning("unknown socket type [%d]", type);
        sw_set_errno(ESOCKTNOSUPPORT);
        swoole_set_last_error(sw_errno());
        return nullptr;
    }

    return make_socket(type, fd_type, sock_domain, sock_type, 0, flags);
}

Socket *make_socket(SocketType type, FdType fd_type, int sock_domain, int sock_type, int socket_protocol, int flags) {
    swSocketFd sockfd = (swSocketFd) swoole::socket(sock_domain, sock_type, socket_protocol, flags);
    if (sockfd == SW_BAD_SOCKET) {
        swoole_set_last_error(sw_errno());
        return nullptr;
    }

    auto _socket = make_socket(sockfd, fd_type);
    _socket->nonblock = !!(flags & SW_SOCK_NONBLOCK);
    _socket->cloexec = !!(flags & SW_SOCK_CLOEXEC);
    _socket->socket_type = type;
    return _socket;
}

int socket(int sock_domain, int sock_type, int socket_protocol, int flags) {
    bool nonblock = flags & SW_SOCK_NONBLOCK;
    bool cloexec = flags & SW_SOCK_CLOEXEC;

#ifdef _WIN32
    swSocketFd sockfd = WSASocketW(sock_domain, sock_type, socket_protocol, nullptr, 0, WSA_FLAG_OVERLAPPED);
    if (sockfd == SW_BAD_SOCKET) {
        return -1;
    }
    if (nonblock || cloexec) {
        if (!network::_fcntl_set_option((int) sockfd, nonblock ? 1 : -1, cloexec ? 1 : -1)) {
            closesocket(sockfd);
            return -1;
        }
    }
#elif defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
    int sock_flags = 0;
    if (nonblock) {
        sock_flags |= SOCK_NONBLOCK;
    }
    if (cloexec) {
        sock_flags |= SOCK_CLOEXEC;
    }
    swSocketFd sockfd = ::socket(sock_domain, sock_type | sock_flags, socket_protocol);
    if (sockfd == SW_BAD_SOCKET) {
        return -1;
    }
#else
    swSocketFd sockfd = ::socket(sock_domain, sock_type, socket_protocol);
    if (sockfd == SW_BAD_SOCKET) {
        return -1;
    }
    if (nonblock || cloexec) {
        if (!network::_fcntl_set_option((int) sockfd, nonblock ? 1 : -1, cloexec ? 1 : -1)) {
            close((int) sockfd);
            return -1;
        }
    }
#endif
    return (int) sockfd;
}

Socket *make_server_socket(SocketType type, const char *address, int port, int backlog) {
    Socket *sock = swoole::make_socket(type, SW_FD_STREAM_SERVER, SW_SOCK_CLOEXEC);
    if (sock == nullptr) {
        swoole_sys_warning("socket() failed");
        return nullptr;
    }
    // Only TCP sockets need to rebind addresses held by TIME_WAIT. Enabling reuse for datagram sockets can allow
    // duplicate binds.
    if (sock->is_tcp() && sock->set_reuse_addr() < 0) {
        swoole_sys_warning("setsockopt(%d, SO_REUSEADDR) failed", sock->get_fd());
    }
    if (sock->bind(address, port) < 0) {
        swoole_sys_warning("bind(%d, %s:%d, %d) failed", sock->get_fd(), address, port, backlog);
        goto __cleanup;
    }
    if (sock->is_stream() && sock->listen(backlog) < 0) {
        swoole_sys_warning("listen(%d, %s:%d, %d) failed", sock->get_fd(), address, port, backlog);
        goto __cleanup;
    }
    if (sock->get_name() < 0) {
        swoole_sys_warning("getsockname(%d) failed", sock->get_fd());
    __cleanup:
        sock->free();
        return nullptr;
    }
    return sock;
}

Socket *make_socket(swSocketFd fd, FdType fd_type) {
    auto *socket = new Socket();
    socket->fd = fd;
    socket->fd_type = fd_type;
    socket->removed = 1;
    return socket;
}

}  // namespace swoole
