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
  | @link     https://www.swoole.com/                                    |
  | @contact  team@swoole.com                                            |
  | @license  https://github.com/swoole/swoole-src/blob/master/LICENSE   |
  | @Author   Tianfeng Han  <rango@swoole.com>                           |
  +----------------------------------------------------------------------+
*/

#include "swoole_uring_socket.h"
#include "socket_transfer.h"
#include "swoole_coroutine_socket.h"
#include "swoole_coroutine_system.h"
#include "swoole_util.h"
#include "swoole_iouring.h"

typedef swoole::network::Socket NetSocket;

#ifdef SW_USE_IOURING
namespace swoole {
namespace coroutine {

bool UringSocket::connect(const sockaddr *addr, socklen_t addrlen) {
    if (sw_unlikely(!is_available(SW_EVENT_RDWR))) {
        return false;
    }

    IoBinding binding(this, SW_EVENT_RDWR);
    int retval = Iouring::connect(socket->get_fd(), addr, addrlen, socket->connect_timeout);
    if (retval < 0) {
        set_err(errno);
        return false;
    }

    connected = true;
    socket->get_name();
    set_err(0);
    return true;
}

UringSocket *UringSocket::accept(double timeout) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return nullptr;
    }
    if (ssl_is_enable() && sw_unlikely(ssl_context->context == nullptr) && !ssl_context_create()) {
        return nullptr;
    }

    IoBinding binding(this, SW_EVENT_READ);
    network::Socket *conn = uring_accept(timeout == 0 ? socket->read_timeout : timeout);

    if (conn == nullptr) {
        set_err(errno);
        return nullptr;
    }

    auto *client_sock = new UringSocket(conn, this);
    if (sw_unlikely(client_sock->get_fd() < 0)) {
        swoole_sys_warning("new Socket() failed");
        set_err(errno);
        delete client_sock;
        return nullptr;
    }

    return client_sock;
}

bool UringSocket::cancel(EventType event) {
    if (sw_unlikely(resolve_state_ != ResolveState::IDLE)) {
        return Socket::cancel(event);
    }
    Coroutine *co = get_bound_co(event);
    if (!co) {
        return false;
    }
    if (event != SW_EVENT_READ && event != SW_EVENT_WRITE) {
        set_err(EINVAL);
        return false;
    }
    if (!SwooleTG.iouring) {
        set_err(SW_ERROR_CO_CANNOT_CANCEL);
        return false;
    }
    set_err(ECANCELED);
    return co->cancel();
}

bool UringSocket::wait_for_pending_io() {
    if (sw_unlikely(resolve_state_ != ResolveState::IDLE)) {
        return Socket::wait_for_pending_io();
    }
    if (has_bound() && !SwooleTG.iouring) {
        set_err(SW_ERROR_CO_CANNOT_CANCEL);
        return false;
    }
    return wait_for_pending_io_impl([]() -> int {
        if (!SwooleTG.iouring) {
            return SW_ERROR_CO_CANNOT_CANCEL;
        }
        return SwooleTG.iouring->wait_for_completion() < 0 ? errno : 0;
    });
}

NetSocket *UringSocket::uring_accept(double timeout) {
    auto *client_socket = new NetSocket();
    int fd = Iouring::accept(socket->get_fd(),
                             reinterpret_cast<sockaddr *>(&client_socket->info.addr),
                             &client_socket->info.len,
                             SOCK_CLOEXEC | SOCK_NONBLOCK,
                             timeout);
    if (fd < 0) {
        delete client_socket;
        return nullptr;
    }

    client_socket->fd = fd;
    client_socket->removed = 1;
    client_socket->info.type = socket->socket_type;
    client_socket->nonblock = 1;
    client_socket->cloexec = 1;

    return client_socket;
}

ssize_t UringSocket::uring_send(const void *_buf, size_t _n) {
    return Iouring::send(socket->get_fd(), _buf, _n, 0, socket->write_timeout);
}

ssize_t UringSocket::uring_recv(void *_buf, size_t _n) {
    return socket->track_recv_result(Iouring::recv(socket->get_fd(), _buf, _n, 0, socket->read_timeout), _n);
}

ssize_t UringSocket::uring_readv(const struct iovec *iovec, int count) {
    const ssize_t n = Iouring::readv(socket->get_fd(), iovec, count, socket->read_timeout);
    return socket->track_recv_result(n, iovec, count);
}

ssize_t UringSocket::uring_writev(const struct iovec *iovec, int count) {
    return Iouring::writev(socket->get_fd(), iovec, count, socket->write_timeout);
}

ssize_t UringSocket::uring_sendfile(const File &file, int64_t *offset, size_t size) {
    return Iouring::sendfile(socket->get_fd(), file.get_fd(), offset, size, socket->write_timeout);
}

ssize_t UringSocket::read(void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
    IoBinding binding(this, SW_EVENT_READ);
    const ssize_t n = Iouring::read(socket->get_fd(), _buf, _n, socket->read_timeout);
    return check_completion_result(socket->track_recv_result(n, _n));
}

ssize_t UringSocket::write(const void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }
    IoBinding binding(this, SW_EVENT_WRITE);
    return check_completion_result(Iouring::write(socket->get_fd(), _buf, _n, socket->write_timeout));
}

ssize_t UringSocket::recvmsg(msghdr *msg, int flags) {
    if (flags & MSG_DONTWAIT) {
        return Socket::recvmsg(msg, flags);
    }
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
    IoBinding binding(this, SW_EVENT_READ);
    const ssize_t n = Iouring::recvmsg(socket->get_fd(), msg, flags, socket->read_timeout);
    return check_completion_result(socket->track_recvmsg_result(n, msg, flags));
}

ssize_t UringSocket::sendmsg(const msghdr *msg, int flags) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }
    IoBinding binding(this, SW_EVENT_WRITE);
    return check_completion_result(Iouring::sendmsg(socket->get_fd(), msg, flags, socket->write_timeout));
}

ssize_t UringSocket::recvfrom(void *_buf, size_t _n, sockaddr *_addr, socklen_t *_socklen) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
    IoBinding binding(this, SW_EVENT_READ);
    const ssize_t n = Iouring::recvfrom(socket->get_fd(), _buf, _n, _addr, _socklen, socket->read_timeout);
    return check_completion_result(socket->track_recv_result(n, _n));
}

ssize_t UringSocket::sendto(const std::string &host, int port, const void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }

    ssize_t retval = 0;
    network::Address addr;

    if (!socket->is_dgram()) {
        set_err(EPROTONOSUPPORT);
        return -1;
    }

    auto ip_addr = host;

    SW_LOOP_N(2) {
        if (!addr.assign(type, ip_addr, port, false)) {
            if (swoole_get_last_error() == SW_ERROR_BAD_HOST_ADDR) {
                ip_addr = System::gethostbyname(host, sock_domain, socket->dns_timeout);
                if (!ip_addr.empty()) {
                    continue;
                }
            }
            set_err();
            return -1;
        }
        break;
    }

    IoBinding binding(this, SW_EVENT_WRITE);
    retval = Iouring::sendto(socket->get_fd(), _buf, _n, 0, &addr.addr.ss, addr.len, socket->write_timeout);

    swoole_trace_log(SW_TRACE_SOCKET, "sendto %ld/%ld bytes, errno=%d", retval, _n, errno);

    return check_completion_result(retval);
}

ssize_t UringSocket::recv(void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }

    IoBinding binding(this, SW_EVENT_READ);
    return has_ssl() ? ssl_recv(_buf, _n) : check_completion_result(uring_recv(_buf, _n));
}

ssize_t UringSocket::send(const void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }

    IoBinding binding(this, SW_EVENT_WRITE);
    return has_ssl() ? ssl_send(_buf, _n) : check_completion_result(uring_send(_buf, _n));
}

ssize_t UringSocket::recv_all(void *_buf, size_t _n) {
    const double timeout = has_ssl() ? 0 : socket->read_timeout;
    return transfer_all(
        *this,
        static_cast<char *>(_buf),
        _n,
        timeout,
        [this](char *buf, size_t length) { return recv(buf, length); },
        [this](char *buf, size_t length, double remaining) -> ssize_t {
            if (sw_unlikely(!is_available(SW_EVENT_READ))) {
                return -1;
            }
            IoBinding binding(this, SW_EVENT_READ);
            const ssize_t n = Iouring::recv(socket->get_fd(), buf, length, 0, remaining);
            return check_completion_result(socket->track_recv_result(n, length));
        });
}

ssize_t UringSocket::send_all(const void *_buf, size_t _n) {
    const double timeout = has_ssl() ? 0 : socket->write_timeout;
    return transfer_all(
        *this,
        static_cast<const char *>(_buf),
        _n,
        timeout,
        [this](const char *buf, size_t length) { return send(buf, length); },
        [this](const char *buf, size_t length, double remaining) -> ssize_t {
            if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
                return -1;
            }
            IoBinding binding(this, SW_EVENT_WRITE);
            return check_completion_result(Iouring::send(socket->get_fd(), buf, length, 0, remaining));
        });
}

bool UringSocket::poll(EventType _type, double timeout) {
    if (sw_unlikely(!is_available(_type))) {
        return false;
    }

    struct pollfd fds[1];
    fds[0].events = translate_events_to_poll(_type);
    fds[0].fd = socket->get_fd();
    fds[0].revents = 0;

    const int timeout_ms = poll_timeout_ms(*socket, _type, timeout);
    IoBinding binding(this, timeout_ms == 0 ? SW_EVENT_NULL : _type);
    int rc = Iouring::poll(fds, 1, timeout_ms);
    if (rc != 1) {
        set_err(rc == 0 ? ETIMEDOUT : errno);
        return false;
    }
    // Completion can race with shutdown while close() drains the poll.
    return is_available(SW_EVENT_NULL);
}

bool UringSocket::sendfile(const char *filename, int64_t offset, size_t length) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return false;
    }
    if (sw_unlikely(offset < 0)) {
        set_err(EINVAL);
        return false;
    }

    File file(filename, O_RDONLY);
    if (!resolve_sendfile_length(*this, file, offset, length)) {
        return false;
    }

    return sendfile(file, offset, length);
}

bool UringSocket::sendfile(const File &file, int64_t offset, size_t length) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return false;
    }
    IoBinding binding(this, SW_EVENT_WRITE);
    const bool ssl = has_ssl();
    const ssize_t retval = ssl ? ssl_sendfile(file, &offset, length) : uring_sendfile(file, &offset, length);

    const bool complete = retval >= 0 && static_cast<size_t>(retval) == length;
    if (!ssl && !complete) {
        set_err(errno != 0 ? errno : EIO);
        return false;
    }
    return complete;
}

ssize_t UringSocket::readv(network::IOVector *io_vector) {
    ssize_t retval;
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }

    IoBinding binding(this, SW_EVENT_READ);
    do {
        if (has_ssl()) {
            retval = ssl_readv(io_vector);
        } else {
            retval = uring_readv(io_vector->get_iterator(), io_vector->get_remain_count());
            io_vector->update_iterator(retval);
        }
    } while (retval < 0 && errno == EINTR);

    return has_ssl() ? retval : check_completion_result(retval);
}

ssize_t UringSocket::writev(network::IOVector *io_vector) {
    ssize_t retval;
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }

    IoBinding binding(this, SW_EVENT_WRITE);
    do {
        if (has_ssl()) {
            // ssl_writev() advances the iterator and preserves errors after a partial write.
            retval = ssl_writev(io_vector);
        } else {
            retval = uring_writev(io_vector->get_iterator(), io_vector->get_remain_count());
            io_vector->update_iterator(retval);
        }
    } while (retval < 0 && errno == EINTR);

    return has_ssl() ? retval : check_completion_result(retval);
}

ssize_t UringSocket::readv_all(network::IOVector *io_vector) {
    ssize_t retval = 0;
    size_t total_bytes = 0;

    do {
        retval = readv(io_vector);
        if (retval <= 0) {
            break;
        }
        total_bytes += retval;
    } while (retval > 0 && io_vector->get_remain_count() > 0);

    return retval < 0 && total_bytes == 0 ? -1 : total_bytes;
}

ssize_t UringSocket::writev_all(network::IOVector *io_vector) {
    ssize_t retval = 0;
    size_t total_bytes = 0;

    do {
        retval = writev(io_vector);
        if (retval <= 0) {
            break;
        }
        total_bytes += retval;
        // ssl_writev() already loops until all data is sent or a TLS write fails.
        if (has_ssl()) {
            break;
        }
    } while (retval > 0 && io_vector->get_remain_count() > 0);

    return retval < 0 && total_bytes == 0 ? -1 : total_bytes;
}

bool UringSocket::ssl_bio_write() {
    if (BIO_ctrl_pending(wbio) == 0) {
        return true;
    }
    // The SSL caller can still reference the protocol's plaintext write buffer.
    String ciphertext(SW_BUFFER_SIZE_BIG);

    while (true) {
        size_t pending = BIO_ctrl_pending(wbio);
        if (pending == 0) {
            break;
        }

        int nread = BIO_read(wbio, ciphertext.str, ciphertext.size);
        if (nread <= 0) {
            set_err(SW_ERROR_SSL_BAD_PROTOCOL);
            return false;
        }

        ssize_t written = 0;
        while (written < nread) {
            ssize_t n = uring_send(ciphertext.str + written, nread - written);
            if (n > 0) {
                written += n;
            } else if (n == 0) {
                errno = SW_ERROR_SSL_RESET;
                return false;
            } else {
                if (errno == EINTR) {
                    continue;
                }
                set_err(errno);
                return false;
            }
        }
    }

    return true;
}

bool UringSocket::ssl_bio_read() {
    // Keep TLS records separate from the partial plaintext packet in the read buffer.
    String ciphertext(SW_BUFFER_SIZE_BIG);
    ssize_t rv;
    do {
        rv = uring_recv(ciphertext.str, ciphertext.size);
    } while (rv < 0 && errno == EINTR);

    if (rv > 0) {
        int written = BIO_write(rbio, ciphertext.str, static_cast<int>(rv));
        if (written != rv) {
            set_err(SW_ERROR_SSL_BAD_PROTOCOL);
            return false;
        }
        return true;
    } else if (rv == 0) {
        set_err(SW_ERROR_SSL_RESET);
        return false;
    } else {
        set_err(errno);
        return false;
    }
}

bool UringSocket::ssl_bio_prepare() {
    if (BIO_ctrl_pending(wbio) > 0) {
        if (!ssl_bio_write()) {
            check_completion_result(-1);
            return false;
        }
    }
    return true;
}

bool UringSocket::ssl_bio_perform(int rc, const char *fn, size_t read_length) {
    // Capture the error before draining the BIO, which can yield to another TLS operation.
    const int error = SSL_get_error(socket->ssl, rc);
    const int system_error = error == SSL_ERROR_SYSCALL ? sw_errno() : 0;
    const auto err_code = error == SSL_ERROR_SSL ? ERR_get_error() : 0;
    if (!ssl_bio_prepare()) {
        return false;
    }

    if (error == SSL_ERROR_WANT_WRITE) {
        return true;
    } else if (error == SSL_ERROR_WANT_READ) {
        if (ssl_bio_read()) {
            return true;
        }
        check_completion_result(-1);
        return false;
    } else if (error == SSL_ERROR_ZERO_RETURN) {
        socket->track_recv_result(0, read_length);
        swoole_debug("%s(fd=%d) return zero value", fn, socket->get_fd());
        set_err(SW_ERROR_SSL_RESET);
        return false;
    } else if (error == SSL_ERROR_SYSCALL) {
        set_err(system_error ? system_error : SW_ERROR_SSL_RESET);
        return false;
    } else {
        if (err_code) {
            char error_buf[512];
            ERR_error_string_n(err_code, error_buf, sizeof(error_buf));
            swoole_notice("%s(fd=%d) to server[%s:%d] failed. Error: %s[%d|%d]",
                          fn,
                          socket->get_fd(),
                          socket->info.get_addr(),
                          socket->info.get_port(),
                          error_buf,
                          error,
                          ERR_GET_REASON(err_code));
            set_err(SW_ERROR_SSL_BAD_PROTOCOL, error_buf);
        } else {
            set_err(SW_ERROR_SSL_BAD_PROTOCOL);
        }
        return false;
    }
}

void UringSocket::ssl_close() const {
    // The alert produced by SSL_shutdown() only lands in the memory BIO, push it out before the SSL object is freed.
    // This is best effort: if the peer cannot take it right now, the close_notify is dropped.
    if (wbio && socket->ssl_shutdown()) {
        char ciphertext[SW_BUFFER_SIZE_STD];
        int nread;
        while ((nread = BIO_read(wbio, ciphertext, sizeof(ciphertext))) > 0) {
            if (::send(sock_fd, ciphertext, nread, MSG_DONTWAIT | MSG_NOSIGNAL) != nread) {
                break;
            }
        }
    }
    Socket::ssl_close();
}

bool UringSocket::ssl_handshake() {
    if (!ssl_prepare_handshake()) {
        return false;
    }
    // The handshake alternates reads and writes, so close() must wait for it instead of freeing SSL/BIO under it.
    IoBinding binding(this, SW_EVENT_RDWR);
    rbio = BIO_new(BIO_s_mem());
    wbio = BIO_new(BIO_s_mem());
    SSL_set_bio(socket->ssl, rbio, wbio);

    const char *fn;
    if (ssl_is_server) {
        fn = "ssl_accept";
        SSL_set_accept_state(socket->ssl);
    } else {
        fn = "ssl_connect";
        SSL_set_connect_state(socket->ssl);
    }

    while (true) {
        ERR_clear_error();
        auto rs = SSL_do_handshake(socket->ssl);
        if (rs == 1) {
            break;
        }
        if (ssl_bio_perform(rs, fn)) {
            continue;
        } else {
            return false;
        }
    }

    // OpenSSL can finish locally while the final handshake records are still queued in wbio.
    return ssl_bio_prepare() && ssl_finish_handshake();
}

ssize_t UringSocket::ssl_readv(network::IOVector *io_vector) {
    ssize_t retval, total_bytes = 0;

    do {
        retval = ssl_recv(io_vector->get_iterator()->iov_base, io_vector->get_iterator()->iov_len);
        total_bytes += retval > 0 ? retval : 0;
        io_vector->update_iterator(retval);
    } while (retval > 0 && io_vector->get_remain_count() > 0);

    return total_bytes > 0 ? total_bytes : retval;
}

ssize_t UringSocket::ssl_writev(network::IOVector *io_vector) {
    ssize_t retval, total_bytes = 0;
    char gathered[SW_SSL_BUFFER_SIZE];

    do {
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

ssize_t UringSocket::ssl_recv(void *_buf, size_t _n) {
    while (true) {
        ERR_clear_error();
        int n = SSL_read(socket->ssl, _buf, _n);
        if (n > 0) {
            return ssl_bio_prepare() ? n : -1;
        }
        if (!ssl_bio_perform(n, "ssl_recv", _n)) {
            return -1;
        }
    }
}

ssize_t UringSocket::ssl_send(const void *_buf, size_t _n) {
    while (true) {
        ERR_clear_error();
        int n = SSL_write(socket->ssl, _buf, _n);
        if (n > 0) {
            return ssl_bio_prepare() ? n : -1;
        }
        if (!ssl_bio_perform(n, "ssl_send")) {
            return -1;
        }
    }
}

ssize_t UringSocket::ssl_sendfile(const File &file, int64_t *offset, size_t size) {
    return sendfile_over_tls(
        *socket, file, *offset, size, [this](const void *buf, size_t n) { return ssl_send(buf, n); });
}

ssize_t UringSocket::send_once(const void *buf, size_t count) {
    NetSocket *socket = get_socket();
    if (!has_ssl()) {
        return socket->send(buf, count, 0);
    }

    ssize_t send_bytes = 0;
    do {
        send_bytes = socket->send(buf, count, 0);
        if (send_bytes == SW_ERR && socket->ssl_want_read == 0 && socket->ssl_want_write == 0) {
            return -1;
        }

        if (!ssl_bio_prepare()) {
            return -1;
        }

        if (socket->ssl_want_read == 1 && !ssl_bio_read()) {
            return -1;
        }

        if (socket->ssl_want_write == 1 && !ssl_bio_write()) {
            return -1;
        }
    } while (send_bytes < 0);

    return send_bytes;
}

ssize_t UringSocket::recv_once(void *buf, size_t count) {
    NetSocket *socket = get_socket();
    if (!has_ssl()) {
        return socket->recv(buf, count, 0);
    }

    ssize_t recv_bytes = 0;
    do {
        recv_bytes = socket->recv(buf, count, 0);
        if (recv_bytes == SW_ERR && socket->ssl_want_read == 0 && socket->ssl_want_write == 0) {
            return -1;
        }

        if (!ssl_bio_prepare()) {
            return -1;
        }

        if (socket->ssl_want_read == 1 && !ssl_bio_read()) {
            return -1;
        }

        if (socket->ssl_want_write == 1 && !ssl_bio_write()) {
            return -1;
        }
    } while (recv_bytes < 0);

    return recv_bytes;
}
};  // namespace coroutine
};  // namespace swoole
#endif
