/*
 +----------------------------------------------------------------------+
 | Swoole                                                               |
 +----------------------------------------------------------------------+
 | Copyright (c) 2012-2017 The Swoole Group                             |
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

#include "swoole_string.h"
#include "swoole_socket.h"
#include "swoole_protocol.h"

namespace swoole {
bool Protocol::set_package_eof(const char *eof, size_t length) {
    static_assert(SW_DATA_EOF_MAXLEN <= UINT8_MAX, "EOF length must fit in package_eof_len");
    if (length == 0 || length > sizeof(package_eof)) {
        return false;
    }
    memcpy(package_eof, eof, length);
    package_eof_len = static_cast<uint8_t>(length);
    return true;
}

#define proto_error(_sock, _error, _fmt, ...)                                                                          \
    do {                                                                                                               \
        network::Address _remote_addr;                                                                                 \
        if (_sock->get_peer_name(&_remote_addr) < 0) {                                                                 \
            _remote_addr = _sock->info;                                                                                \
        }                                                                                                              \
        swoole_error_log(                                                                                              \
            SW_LOG_WARNING, _error, _fmt "<%s:%d>", ##__VA_ARGS__, _remote_addr.get_addr(), _remote_addr.get_port());  \
    } while (0)

static void log_oversized_eof_packet(network::Socket *socket, size_t length) {
    proto_error(socket, SW_ERROR_PACKAGE_LENGTH_TOO_LARGE, "The received data packet is too large, length=%zu", length);
}

/**
 * return the package total length
 */
ssize_t Protocol::default_length_func(const Protocol *protocol, network::Socket *socket, PacketLength *pl) {
    uint16_t length_offset = protocol->package_length_offset;
    uint8_t package_length_size =
        protocol->get_package_length_size ? protocol->get_package_length_size(socket) : protocol->package_length_size;

    if (package_length_size == 0) {
        // protocol error
        return SW_ERR;
    }
    /**
     * no have length field, wait more data
     */
    if (pl->buf_size < length_offset + package_length_size) {
        pl->header_len = length_offset + package_length_size;
        return 0;
    }
    int64_t body_length = swoole_unpack(protocol->package_length_type, pl->buf + length_offset);
    // Length error
    // Protocol length is not legitimate, out of bounds or exceed the allocated length
    if (body_length < 0 || body_length > INT64_MAX - static_cast<int64_t>(protocol->package_body_offset)) {
        return SW_ERR;
    }
    swoole_debug("length=%ld", protocol->package_body_offset + body_length);
    // header_len is kept as the length-field width on the success path.
    // Incomplete-header callers use the 0-return branch above when they need the full header span.
    pl->header_len = protocol->package_length_size;

    // total package length
    return protocol->package_body_offset + body_length;
}

int Protocol::recv_split_by_eof(network::Socket *socket, String *buffer) const {
    RecvData rdata{};

    if (socket->is_recv_stopped()) {
        return SW_OK;
    }
    if (buffer->length < package_eof_len) {
        if (sw_unlikely(buffer->length >= package_max_length)) {
            log_oversized_eof_packet(socket, buffer->length);
            return SW_CLOSE;
        }
        return SW_CONTINUE;
    }

    size_t delivered_end = 0;
    bool delivery_failed = false;
    ssize_t n = buffer->split(package_eof, package_eof_len, [&](const char *data, size_t length) -> int {
        if (sw_unlikely(length > package_max_length)) {
            log_oversized_eof_packet(socket, length);
            delivery_failed = true;
            return false;
        }
        rdata.info.len = length;
        rdata.data = data;
        // The buffer may be released by onPackage() if it closes the connection synchronously.
        delivered_end = data + length - buffer->str;
        if (onPackage(this, socket, &rdata) < 0 || socket->close_wait) {
            delivery_failed = true;
            return false;
        }
        if (socket->is_recv_stopped()) {
            return false;
        }
        return true;
    });

    if (delivery_failed) {
        return SW_CLOSE;
    }
    if (socket->is_recv_stopped()) {
        // onPackage() paused receiving: drop the delivered packets so that a resumed read does not deliver them again.
        if (delivered_end < buffer->length) {
            buffer->reduce(delivered_end);
            buffer->offset = 0;
            socket->skip_recv = 1;
        } else {
            buffer->clear();
        }
        return SW_OK;
    }
    if (n < 0) {
        return SW_CLOSE;
    }
    if (n > 0) {
        if (static_cast<size_t>(n) < buffer->length) {
            buffer->reduce(n);
            buffer->offset = buffer->length > package_eof_len ? buffer->length - package_eof_len : 0;
        } else {
            buffer->clear();
        }
    }

    // Split leaves only the unfinished packet. It needs at least one more byte to reach EOF.
    if (sw_unlikely(buffer->length >= package_max_length)) {
        log_oversized_eof_packet(socket, buffer->length);
        return SW_CLOSE;
    }
    if (n == 0 || socket->ssl) {
        return SW_CONTINUE;
    }

    return SW_OK;
}

/**
 * @return SW_ERR: close the connection
 * @return SW_OK: continue
 */
int Protocol::recv_with_length_protocol(network::Socket *socket, String *buffer) const {
    RecvData rdata{};
    ssize_t package_length;
    uint8_t _package_length_size = get_package_length_size ? get_package_length_size(socket) : package_length_size;
    uint32_t recv_size = 0;
    ssize_t recv_n = 0;

    if (socket->is_recv_stopped()) {
        return SW_OK;
    }
    // protocol error
    if (get_package_length_size && _package_length_size == 0) {
        return SW_ERR;
    }

    if (socket->skip_recv) {
        socket->skip_recv = 0;
        if (socket->recv_wait && buffer->length >= static_cast<size_t>(buffer->offset)) {
            goto _do_dispatch;
        }
        goto _do_get_length;
    }

    // The HTTP parser uses buffer->offset as a scan position. When a connection switches to this protocol
    // (WebSocket upgrade, HTTP/2), a stale offset must not be mistaken for the length of a pending packet.
    if (!socket->recv_wait) {
        buffer->offset = 0;
    }

_do_recv:
    if (socket->is_recv_stopped()) {
        return SW_OK;
    }
    if (buffer->offset > 0) {
        // Defensive: a pending packet that is already complete must never reach the read below, where the unsigned
        // size computation would wrap around and overflow the buffer.
        if (sw_unlikely(buffer->length >= (size_t) buffer->offset)) {
            return SW_ERR;
        }
        recv_size = buffer->offset - buffer->length;
        // The buffer grows with the bytes that arrive. A declared length alone must not reserve the whole packet.
        if (buffer->length == buffer->size) {
            buffer->extend(SW_MIN(buffer->size * 2, (size_t) buffer->offset));
        }
        if (recv_size > buffer->size - buffer->length) {
            recv_size = buffer->size - buffer->length;
        }
    } else {
        recv_size = package_length_offset + _package_length_size;
        if (sw_unlikely(buffer->size < recv_size)) {
            buffer->extend(recv_size);
        }
        // A partially received header must not make the read run past the end of the buffer.
        if (sw_unlikely(buffer->length + recv_size > buffer->size)) {
            recv_size = buffer->size - buffer->length;
        }
    }

    recv_n = socket->recv(buffer->str + buffer->length, recv_size, 0);
    if (recv_n < 0) {
        switch (socket->catch_read_error(errno)) {
        case SW_ERROR:
            swoole_sys_warning("recv(%d, %d) failed", socket->fd, recv_size);
            return SW_OK;
        case SW_CLOSE:
            return SW_ERR;
        default:
            return SW_OK;
        }
    } else if (recv_n == 0) {
        return SW_ERR;
    } else {
        buffer->length += recv_n;

        if (socket->recv_wait) {
            if (buffer->length >= (size_t) buffer->offset) {
            _do_dispatch:
                if (socket->is_recv_stopped()) {
                    socket->skip_recv = 1;
                    return SW_OK;
                }
                rdata.info.len = buffer->offset;
                rdata.data = buffer->str;
                if (onPackage(this, socket, &rdata) < 0 || socket->close_wait) {
                    return SW_ERR;
                }
                if (socket->is_recv_stopped()) {
                    // The owner is paused, not closed. Its receive buffer may be stored outside the Socket.
                    socket->recv_wait = 0;
                    if (buffer->length > (size_t) buffer->offset) {
                        buffer->reduce(buffer->offset);
                        socket->skip_recv = 1;
                    } else {
                        buffer->clear();
                    }
                    return SW_OK;
                }
                socket->recv_wait = 0;

                if (buffer->length > (size_t) buffer->offset) {
                    buffer->reduce(buffer->offset);
                    goto _do_get_length;
                } else {
                    buffer->clear();
                }
            } else if ((size_t) recv_n == recv_size) {
                // The buffer is full and more of the packet may already be waiting in the socket.
                goto _do_recv;
            }
            if (socket->ssl) {
                goto _do_recv;
            }
            return SW_OK;
        } else {
        _do_get_length:
            // TODO: support dynamic calculation of header buffer length (recv_size)
            {
                auto status = resolve_package_length(socket, buffer->str, buffer->length, &package_length);
                // package_length_func closed the connection synchronously: the buffer is already released
                if (socket->close_wait) {
                    return SW_OK;
                }
                switch (status) {
                case PackageLengthStatus::MALFORMED:
                    // invalid package, close connection.
                    proto_error(socket,
                                SW_ERROR_PACKAGE_MALFORMED_DATA,
                                "received %zu bytes of malformed data, remote_addr=",
                                buffer->length);
                    return SW_ERR;
                case PackageLengthStatus::NEED_MORE:
                    if (buffer->length == recv_size) {
                        swoole_error_log(SW_LOG_WARNING,
                                         SW_ERROR_PACKAGE_LENGTH_NOT_FOUND,
                                         "bad request, no length found in %zu bytes, remote_addr=",
                                         buffer->length);
                        return SW_ERR;
                    }
                    return SW_OK;
                case PackageLengthStatus::TOO_LARGE:
                    proto_error(socket,
                                SW_ERROR_PACKAGE_LENGTH_TOO_LARGE,
                                "the received packet length %ld is too large, remote_addr=",
                                package_length);
                    return SW_ERR;
                case PackageLengthStatus::OK:
                    break;
                }
            }
            // get length success
            socket->recv_wait = 1;
            buffer->offset = package_length;

            if (buffer->length >= (size_t) package_length) {
                goto _do_dispatch;
            } else {
                goto _do_recv;
            }
        }
    }
    return SW_OK;
}

PackageLengthStatus Protocol::resolve_package_length(
    network::Socket *socket, const char *buf, size_t len, ssize_t *package_length, uint32_t *header_len) const {
    // A user callback may close the client and release this Protocol.
    const auto max_length = package_max_length;
    PacketLength pl{buf, (uint32_t) len, 0};
    ssize_t length = get_package_length(this, socket, &pl);
    *package_length = length;
    if (length < 0) {
        return PackageLengthStatus::MALFORMED;
    }
    if (length == 0) {
        if (header_len && pl.header_len != 0) {
            *header_len = pl.header_len;
        }
        return PackageLengthStatus::NEED_MORE;
    }
    if ((size_t) length > max_length) {
        return PackageLengthStatus::TOO_LARGE;
    }
    return PackageLengthStatus::OK;
}

ssize_t Protocol::find_eof_end(const char *buf, size_t len) const {
    ssize_t eof = swoole_strnpos(buf, len, package_eof, package_eof_len);
    return eof < 0 ? -1 : eof + package_eof_len;
}

size_t Protocol::next_eof_buffer_size(size_t size) const {
    size_t new_size = swoole_size_align(size * 2, swoole_pagesize());
    return new_size > package_max_length ? package_max_length : new_size;
}

/**
 * @return SW_ERR: close the connection
 * @return SW_OK: continue
 */
int Protocol::recv_with_eof_protocol(network::Socket *socket, String *buffer) const {
    bool recv_again = false;
    size_t buf_size;
    RecvData rdata{};

    if (socket->is_recv_stopped()) {
        return SW_OK;
    }
    // Packets left in the buffer by a paused connection are parsed without waiting for new data.
    if (socket->skip_recv) {
        socket->skip_recv = 0;
        if (split_by_eof) {
            const int result = recv_split_by_eof(socket, buffer);
            if (result != SW_CONTINUE) {
                return result == SW_CLOSE ? SW_ERR : SW_OK;
            }
        } else {
            return SW_OK;
        }
    }

_recv_data:
    buf_size = buffer->size - buffer->length;
    char *buf_ptr = buffer->str + buffer->length;

    if (buf_size > SW_BUFFER_SIZE_STD) {
        buf_size = SW_BUFFER_SIZE_STD;
    }

    ssize_t n = socket->recv(buf_ptr, buf_size, 0);
    if (n < 0) {
        switch (socket->catch_read_error(errno)) {
        case SW_ERROR:
            swoole_sys_warning("recv from socket#%d failed", socket->fd);
            return SW_OK;
        case SW_CLOSE:
            return SW_ERR;
        default:
            return SW_OK;
        }
    } else if (n == 0) {
        return SW_ERR;
    } else {
        buffer->length += n;

        if (buffer->length < package_eof_len && buffer->length < package_max_length) {
            return SW_OK;
        }

        if (split_by_eof) {
            int retval = recv_split_by_eof(socket, buffer);
            if (retval == SW_CONTINUE) {
                recv_again = true;
            } else if (retval == SW_CLOSE) {
                return SW_ERR;
            } else {
                return SW_OK;
            }
        } else if (buffer->length <= package_max_length && buffer->length >= package_eof_len &&
                   memcmp(buffer->str + buffer->length - package_eof_len, package_eof, package_eof_len) == 0) {
            buffer->offset = buffer->length;
            rdata.info.len = buffer->length;
            rdata.data = buffer->str;
            if (onPackage(this, socket, &rdata) < 0 || socket->close_wait) {
                return SW_ERR;
            }
            buffer->clear();
            if (socket->is_recv_stopped()) {
                // The packet was delivered; do not deliver it again on resume.
                return SW_OK;
            }
            if (socket->ssl && SSL_pending(socket->ssl) > 0) {
                goto _recv_data;
            }
            return SW_OK;
        } else if (sw_unlikely(buffer->length >= package_max_length)) {
            log_oversized_eof_packet(socket, buffer->length);
            return SW_ERR;
        }

        // buffer is full, may have not read data
        if (buffer->length == buffer->size) {
            recv_again = true;
            if (buffer->size < package_max_length) {
                buffer->extend(next_eof_buffer_size(buffer->size));
            }
        }
        // no eof
        if (recv_again) {
            goto _recv_data;
        }
    }
    return SW_OK;
}

}  // namespace swoole

int64_t swoole_unpack(char type, const void *data) {
    switch (type) {
    /*-------------------------8bit-----------------------------*/
    case 'c':  // signed char
        return *(const int8_t *) data;
    case 'C':  // unsigned char
        return *(const uint8_t *) data;

    /*-------------------------16bit-----------------------------*/
    case 's': {  // signed short (16 bit, host byte order)
        int16_t val;
        memcpy(&val, data, sizeof(val));
        return val;
    }
    case 'S': {  // unsigned short (16 bit, host byte order)
        uint16_t val;
        memcpy(&val, data, sizeof(val));
        return val;
    }
    case 'n': {  // unsigned short (16 bit, big endian byte order)
        uint16_t val;
        memcpy(&val, data, sizeof(val));
        return ntohs(val);
    }
    case 'v': {  // unsigned short (16 bit, little endian byte order)
        uint16_t val;
        memcpy(&val, data, sizeof(val));
#if SW_BYTE_ORDER == SW_LITTLE_ENDIAN
        return val;
#else
        return swoole_swap_endian16(val);
#endif
    }

    /*-------------------------Machine dependent size-----------------------------*/
    case 'i': {  // signed integer (machine dependent size and byte order)
        int val;
        memcpy(&val, data, sizeof(val));
        return val;
    }
    case 'I': {  // unsigned integer (machine dependent size and byte order)
        unsigned int val;
        memcpy(&val, data, sizeof(val));
        return val;
    }

    /*-------------------------32bit-----------------------------*/
    case 'l': {  // signed long (32 bit, host byte order)
        int32_t val;
        memcpy(&val, data, sizeof(val));
        return val;
    }
    case 'L': {  // unsigned long (32 bit, host byte order)
        uint32_t val;
        memcpy(&val, data, sizeof(val));
        return val;
    }
    case 'N': {  // unsigned long (32 bit, big endian byte order)
        uint32_t val;
        memcpy(&val, data, sizeof(val));
        return ntohl(val);
    }
    case 'V': {  // unsigned long (32 bit, little endian byte order)
        uint32_t val;
        memcpy(&val, data, sizeof(val));
#if SW_BYTE_ORDER == SW_LITTLE_ENDIAN
        return val;
#else
        return swoole_swap_endian32(val);
#endif
    }

    /*-------------------------64bit-----------------------------*/
    case 'q': {  // signed long long (64 bit, host byte order)
        int64_t val;
        memcpy(&val, data, sizeof(val));
        return val;
    }
    case 'Q': {  // unsigned long long (64 bit, host byte order)
        uint64_t val;
        memcpy(&val, data, sizeof(val));
        return val;
    }
    case 'J': {  // unsigned long long (64 bit, big endian byte order)
        uint64_t val;
        memcpy(&val, data, sizeof(val));
        return swoole_ntoh64(val);  // Network byte order (big endian) to host byte order
    }
    case 'P': {  // unsigned long long (64 bit, little endian byte order)
        uint64_t val;
        memcpy(&val, data, sizeof(val));
#if SW_BYTE_ORDER == SW_LITTLE_ENDIAN
        return val;
#else
        return swoole_swap_endian64(val);
#endif
    }
    default: {
        swoole_error_log(SW_LOG_ERROR, SW_ERROR_INVALID_PARAMS, "Invalid format specifier '%c'", type);
        return -1;
    }
    }
}

uint64_t swoole_hton64(uint64_t value) {
#if SW_BYTE_ORDER == SW_LITTLE_ENDIAN
    return swoole_swap_endian64(value);
#else
    return value;
#endif
}

uint64_t swoole_ntoh64(uint64_t value) {
#if SW_BYTE_ORDER == SW_LITTLE_ENDIAN
    return swoole_swap_endian64(value);
#else
    return value;
#endif
}
