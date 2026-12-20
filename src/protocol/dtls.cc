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

#include "swoole_server.h"

#ifdef SW_SUPPORT_DTLS
namespace swoole {
namespace dtls {
//-------------------------------------------------------------------------------

int BIO_write(BIO *b, const char *data, int dlen) {
    swoole_trace_log(SW_TRACE_SSL, "BIO_write(%d)", dlen);

    auto *session = (Session *) BIO_get_data(b);
    if (session->peer) {
        return session->socket->sendto(*session->peer, data, dlen);
    }
    return session->socket->write(data, dlen);
}

int BIO_read(BIO *b, char *data, int len) {
    auto *session = (Session *) BIO_get_data(b);
    BIO_clear_retry_flags(b);

    if (!session->rxqueue.empty()) {
        Buffer *buffer = session->rxqueue.front();

        swoole_trace("BIO_read(%d, peek=%d)=%d", len, session->peek_mode, buffer->length);

        int n = (buffer->length <= len) ? buffer->length : len;
        memmove(data, buffer->data, n);

        if (!session->peek_mode) {
            session->rxqueue.pop_front();
            sw_free(buffer);
        }

        return n;
    } else {
        BIO_set_retry_read(b);
        return -1;
    }
}

long BIO_ctrl(BIO *b, int cmd, long lval, void *ptrval) {
    long retval = 0;
    auto *session = (Session *) BIO_get_data(b);

    swoole_trace_log(SW_TRACE_SSL, "BIO_ctrl(BIO[%p], cmd[%d], lval[%ld], ptrval[%p])", b, cmd, lval, ptrval);

    switch (cmd) {
    case BIO_CTRL_EOF:
        return session->rxqueue.empty();
    case BIO_CTRL_GET_CLOSE:
        return BIO_get_shutdown(b);
    case BIO_CTRL_SET_CLOSE:
        BIO_set_shutdown(b, (int) lval);
        break;
    case BIO_CTRL_WPENDING:
        return 0;
    case BIO_CTRL_PENDING:
        return (long) session->get_buffer_length();

    case BIO_CTRL_FLUSH:
    case BIO_CTRL_DGRAM_SET_CONNECTED:
    case BIO_CTRL_DGRAM_SET_PEER:
        retval = 1;
        break;
    case BIO_CTRL_DGRAM_GET_PEER:
        if (ptrval) {
            memcpy(ptrval, session->peer ? session->peer : &session->socket->info, sizeof(session->socket->info.addr));
        }
        retval = 1;
        break;
    case BIO_CTRL_DGRAM_QUERY_MTU:
    case BIO_CTRL_DGRAM_GET_FALLBACK_MTU:
        retval = 1500;
        break;
#ifdef BIO_CTRL_DGRAM_GET_MTU_OVERHEAD
    case BIO_CTRL_DGRAM_GET_MTU_OVERHEAD:
        retval = 96;  // random guess
        break;
#endif
#ifdef BIO_CTRL_DGRAM_SET_PEEK_MODE
    case BIO_CTRL_DGRAM_SET_PEEK_MODE:
        ((Session *) BIO_get_data(b))->peek_mode = !!lval;
        retval = 1;
        break;
#endif
    case BIO_CTRL_PUSH:
    case BIO_CTRL_POP:
    case BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT:
        retval = 0;
        break;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    case BIO_CTRL_GET_KTLS_SEND:
    case BIO_CTRL_GET_KTLS_RECV:
        retval = 0;
        break;
#endif
    default:
        swoole_warning("unknown cmd: %d", cmd);
        retval = 0;
        break;
    }

    return retval;
}

int BIO_create(BIO *b) {
    return 1;
}

int BIO_destroy(BIO *b) {
    swoole_trace_log(SW_TRACE_SSL, "BIO_destroy(BIO[%p])\n", b);
    return 1;
}

static BIO_METHOD *_bio_methods = nullptr;

// Called once by swoole_ssl_init(), before any DTLS session is created. Build the
// entire immutable method table before publishing it; session creation only reads it.
bool BIO_methods_init() {
    const int index = BIO_get_new_index();
    if (index < 0) {
        return false;
    }
    auto *methods = BIO_meth_new(index | BIO_TYPE_SOURCE_SINK, "swoole_dtls_bio");
    if (!methods) {
        return false;
    }
    bool success = BIO_meth_set_write(methods, BIO_write) && BIO_meth_set_read(methods, BIO_read) &&
                   BIO_meth_set_ctrl(methods, BIO_ctrl) && BIO_meth_set_create(methods, BIO_create) &&
                   BIO_meth_set_destroy(methods, BIO_destroy);

#ifdef OPENSSL_IS_BORINGSSL
    success = success && BIO_meth_set_ctrl(methods, (long (*)(BIO *, int, long, void *)) BIO_ctrl);
#else
#if OPENSSL_VERSION_NUMBER > 0x1010007fL
    success = success && BIO_meth_set_callback_ctrl(methods, (long (*)(BIO *, int, BIO_info_cb *)) BIO_callback_ctrl);
#else
    success = success && BIO_meth_set_callback_ctrl(methods, (long (*)(BIO *, int, bio_info_cb *)) BIO_callback_ctrl);
#endif
#endif

    if (!success) {
        ::BIO_meth_free(methods);
        return false;
    }
    _bio_methods = methods;
    return true;
}

BIO_METHOD *BIO_get_methods() {
    return _bio_methods;
}

void BIO_meth_free() {
    if (_bio_methods) {
        BIO_meth_free(_bio_methods);
    }

    _bio_methods = nullptr;
}

void Session::append(const char *data, ssize_t len) {
    auto *buffer = static_cast<Buffer *>(sw_malloc(sizeof(Buffer) + len));
    buffer->length = len;
    memcpy(buffer->data, data, buffer->length);
    rxqueue.push_back(buffer);
}

std::unique_ptr<Session> Session::listen(const ListenPort &port,
                                         const network::Address &peer,
                                         const char *data,
                                         size_t length) {
    auto session = std::make_unique<Session>(port.get_socket(), &peer);
    ERR_clear_error();
    session->pending_ssl.reset(SSL_new(port.get_ssl_context()->get_context()));
    auto *ssl = session->pending_ssl.get();
    if (!ssl || !SSL_set_ex_data(ssl, swoole_ssl_get_ex_port_index(), const_cast<ListenPort *>(&port))) {
        swoole_set_last_error(SW_ERROR_SSL_CREATE_SESSION_FAILED);
        return nullptr;
    }
    SSL_set_accept_state(ssl);
#ifdef SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER
    SSL_set_mode(ssl, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
#endif
    auto *bio = BIO_new(BIO_get_methods());
    if (!bio) {
        return nullptr;
    }
    BIO_set_data(bio, session.get());
    BIO_set_init(bio, 1);
    SSL_set_bio(ssl, bio, bio);
    session->append(data, length);
#ifdef OPENSSL_IS_BORINGSSL
    // BoringSSL consumes the initial flight in SSL_accept() instead of DTLSv1_listen().
    SSL_set_enable_ech_grease(ssl, port.get_ssl_context()->grease);
#else
    if (DTLSv1_listen(ssl, nullptr) <= 0) {
        ERR_clear_error();
        return nullptr;
    }
#endif
    // The BIO now belongs to the accepted session. Never retain a pointer into the listener's receive buffer.
    session->peer = nullptr;
    return session;
}

bool Session::attach(Socket *client) {
    if (!SSL_set_ex_data(pending_ssl.get(), swoole_ssl_get_ex_connection_index(), client)) {
        return false;
    }
    socket = client;
    socket->set_buffer_size(Socket::default_buffer_size);
    socket->dtls = 1;
    socket->ssl = pending_ssl.release();
    socket->ssl_state = SW_SSL_STATE_HANDSHAKE;
    return true;
}

//-------------------------------------------------------------------------------
}  // namespace dtls
}  // namespace swoole
#endif
