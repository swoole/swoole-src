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
#include "swoole_websocket.h"

#include <limits>

using swoole::Connection;
using swoole::Protocol;
using swoole::Server;
using swoole::String;
using swoole::network::Socket;

namespace swoole {
namespace websocket {
static inline uint16_t load_uint16(const char *buf) {
    uint16_t value;
    memcpy(&value, buf, sizeof(value));
    return value;
}

static inline uint32_t load_uint32(const char *buf) {
    uint32_t value;
    memcpy(&value, buf, sizeof(value));
    return value;
}

static inline uint64_t load_uint64(const char *buf) {
    uint64_t value;
    memcpy(&value, buf, sizeof(value));
    return value;
}

/*  The following is websocket data frame:
 +-+-+-+-+-------+-+-------------+-------------------------------+
 0                   1                   2                   3   |
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 |
 +-+-+-+-+-------+-+-------------+-------------------------------+
 |F|R|R|R| opcode|M| Payload len |    Extended payload length    |
 |I|S|S|S|  (4)  |A|     (7)     |             (16/64)           |
 |N|V|V|V|       |S|             |   (if payload len==126/127)   |
 | |1|2|3|       |K|             |                               |
 +-+-+-+-+-------+-+-------------+ - - - - - - - - - - - - - - - +
 |     Extended payload length continued, if payload len == 127  |
 + - - - - - - - - - - - - - - - +-------------------------------+
 |                               |Masking-key, if MASK set to 1  |
 +-------------------------------+-------------------------------+
 | Masking-key (continued)       |          Payload Data         |
 +-------------------------------- - - - - - - - - - - - - - - - +
 :                     Payload Data continued ...                :
 + - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - +
 |                     Payload Data continued ...                |
 +---------------------------------------------------------------+
 */
static ssize_t get_package_length_impl(PacketLength *pl) {
    // need more data
    if (pl->buf_size < SW_WEBSOCKET_HEADER_LEN) {
        return 0;
    }
    const char *buf = pl->buf;
    char mask = (buf[1] >> 7) & 0x1;
    // 0-125
    uint64_t payload_length = buf[1] & 0x7f;
    pl->header_len = SW_WEBSOCKET_HEADER_LEN;
    buf += SW_WEBSOCKET_HEADER_LEN;

    // uint16_t, 2byte
    if (payload_length == SW_WEBSOCKET_EXT16_LENGTH) {
        pl->header_len += sizeof(uint16_t);
        if (pl->buf_size < pl->header_len) {
            return 0;
        }
        payload_length = ntohs(load_uint16(buf));
    }
    // uint64_t, 8byte
    else if (payload_length == SW_WEBSOCKET_EXT64_LENGTH) {
        pl->header_len += sizeof(uint64_t);
        if (pl->buf_size < pl->header_len) {
            return 0;
        }
        payload_length = swoole_ntoh64(load_uint64(buf));
    }
    if (mask) {
        pl->header_len += SW_WEBSOCKET_MASK_LEN;
        if (pl->buf_size < pl->header_len) {
            return 0;
        }
    }
    // The return value includes the header. Checking only the payload's sign still
    // allows the addition below to overflow ssize_t, even on a 64-bit platform.
    if (sw_unlikely(payload_length > static_cast<uint64_t>(std::numeric_limits<ssize_t>::max()) - pl->header_len)) {
        return -1;
    }
    swoole_trace_log(
        SW_TRACE_LENGTH_PROTOCOL, "header_length=%u, payload_length=%" PRIu64, pl->header_len, payload_length);

    return (ssize_t) pl->header_len + (ssize_t) payload_length;
}

ssize_t get_package_length(const Protocol *protocol, Socket *conn, PacketLength *pl) {
    return get_package_length_impl(pl);
}

void mask(char *data, size_t len, const char *mask_key) {
    size_t n = len / 8;
    uint32_t mask_value = load_uint32(mask_key);
    uint64_t mask_key64 = ((uint64_t) mask_value << 32) | mask_value;
    size_t i;

    for (i = 0; i < n; i++) {
        uint64_t block = load_uint64(data + i * sizeof(uint64_t));
        block ^= mask_key64;
        memcpy(data + i * sizeof(uint64_t), &block, sizeof(block));
    }

    for (i = n * 8; i < len; i++) {
        data[i] ^= mask_key[i % SW_WEBSOCKET_MASK_LEN];
    }
}

bool encode(String *buffer, const char *data, size_t length, uint8_t opcode, uint8_t _flags) {
    if (sw_unlikely(is_control_frame(opcode) &&
                    ((_flags & FLAG_FIN) == 0 || length > SW_WEBSOCKET_CONTROL_FRAME_PAYLOAD_MAX_LEN))) {
        swoole_warning("invalid websocket control frame: opcode=%u, fin=%u, payload_length=%zu",
                       opcode,
                       !!(_flags & FLAG_FIN),
                       length);
        return false;
    }

    int pos = 0;
    char frame_header[16];
    auto *header = (Header *) frame_header;
    header->FIN = !!(_flags & FLAG_FIN);
    header->OPCODE = opcode;
    header->RSV1 = !!(_flags & FLAG_RSV1);
    header->RSV2 = 0;
    header->RSV3 = 0;
    header->MASK = !!(_flags & FLAG_MASK);
    pos = 2;

    if (length < SW_WEBSOCKET_EXT16_LENGTH) {
        header->LENGTH = length;
    } else if (length <= SW_WEBSOCKET_EXT16_MAX_LEN) {
        header->LENGTH = SW_WEBSOCKET_EXT16_LENGTH;
        uint16_t ext_length = htons(length);
        memcpy(frame_header + pos, &ext_length, sizeof(ext_length));
        pos += sizeof(ext_length);
    } else {
        header->LENGTH = SW_WEBSOCKET_EXT64_LENGTH;
        uint64_t ext_length = swoole_hton64(length);
        memcpy(frame_header + pos, &ext_length, sizeof(ext_length));
        pos += sizeof(ext_length);
    }
    buffer->append(frame_header, pos);
    /**
     * frame body
     */
    if (header->MASK) {
        buffer->append(SW_WEBSOCKET_MASK_DATA, SW_WEBSOCKET_MASK_LEN);
        if (_flags & FLAG_ENCODE_HEADER_ONLY) {
            return true;
        }
        if (length > 0) {
            size_t offset = buffer->length;
            // Warn: buffer may be extended, string pointer will change
            buffer->append(data, length);
            mask(buffer->str + offset, length, SW_WEBSOCKET_MASK_DATA);
        }
    } else {
        if (length > 0 && !(_flags & FLAG_ENCODE_HEADER_ONLY)) {
            buffer->append(data, length);
        }
    }

    return true;
}

bool parse_frame(Frame *frame, const char *data, size_t length) {
    // Validate the available bytes before reading even the fixed two-byte header.
    // This also keeps truncated extended lengths, masks and payloads on one error path.
    PacketLength pl{data, (uint32_t) length, 0};
    ssize_t total_length = get_package_length_impl(&pl);
    if (total_length <= 0 || length < (size_t) total_length) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_WEBSOCKET_INCOMPLETE_PACKET,
                         "incomplete packet, expected length is %zu, actual length is %zu",
                         total_length,
                         length);
        return false;
    }

    frame->header.OPCODE = data[0] & 0xf;
    frame->header.RSV1 = (data[0] >> 6) & 0x1;
    frame->header.RSV2 = (data[0] >> 5) & 0x1;
    frame->header.RSV3 = (data[0] >> 4) & 0x1;
    frame->header.FIN = (data[0] >> 7) & 0x1;
    frame->header.MASK = (data[1] >> 7) & 0x1;
    frame->header.LENGTH = data[1] & 0x7f;

    frame->payload_length = total_length - pl.header_len;
    frame->header_length = pl.header_len;

    /**
     * A control frame must not be compressed(RFC 6455: the RSV1 bit must be 0 for control frames),
     * rejecting such a frame here keeps it away from the permessage-deflate path, see RFC 7692.
     */
    if (sw_unlikely(is_control_frame(frame->header.OPCODE) &&
                    (frame->header.RSV1 || !frame->header.FIN ||
                     frame->payload_length > SW_WEBSOCKET_CONTROL_FRAME_PAYLOAD_MAX_LEN))) {
        swoole_warning("invalid websocket control frame received: opcode=%u, rsv1=%u, fin=%u, payload_length=%zu",
                       frame->header.OPCODE,
                       frame->header.RSV1,
                       frame->header.FIN,
                       frame->payload_length);
        return false;
    }

    swoole_trace_log(SW_TRACE_WEBSOCKET,
                     "decode frame, payload_length=%ld, mask=%d, opcode=%d",
                     frame->payload_length,
                     frame->header.MASK,
                     frame->header.OPCODE);

    if (frame->payload_length == 0) {
        frame->payload = nullptr;
    } else {
        frame->payload = const_cast<char *>(data) + frame->header_length;
        if (frame->header.MASK) {
            memcpy(frame->mask_key, frame->payload - SW_WEBSOCKET_MASK_LEN, SW_WEBSOCKET_MASK_LEN);
        }
    }

    return true;
}

bool decode(Frame *frame, char *data, size_t length) {
    if (!parse_frame(frame, data, length)) {
        return false;
    }

    if (frame->header.MASK && frame->payload_length > 0) {
        mask(frame->payload, frame->payload_length, frame->mask_key);
    }

    return true;
}

bool pack_close_frame(String *buffer, int code, const char *reason, size_t length, uint8_t flags) {
    if (sw_unlikely(length > SW_WEBSOCKET_CLOSE_REASON_MAX_LEN)) {
        return false;
    }

    char payload[SW_WEBSOCKET_HEADER_LEN + SW_WEBSOCKET_CLOSE_CODE_LEN + SW_WEBSOCKET_CLOSE_REASON_MAX_LEN];
    payload[0] = (char) ((code >> 8 & 0xFF));
    payload[1] = (char) ((code & 0xFF));
    if (length > 0) {
        memcpy(payload + SW_WEBSOCKET_CLOSE_CODE_LEN, reason, length);
    }
    flags |= FLAG_FIN;
    if (!encode(buffer, payload, SW_WEBSOCKET_CLOSE_CODE_LEN + length, OPCODE_CLOSE, flags)) {
        return false;
    }
    return true;
}

void print_frame(const Frame *frame) {
    sw_printf("FIN: %x, RSV1: %d, RSV2: %d, RSV3: %d, opcode: %d, MASK: %d, length: %ld\n",
              frame->header.FIN,
              frame->header.RSV1,
              frame->header.RSV2,
              frame->header.RSV3,
              frame->header.OPCODE,
              frame->header.MASK,
              frame->payload_length);

    if (frame->payload_length) {
        sw_printf("payload: %.*s\n", (int) frame->payload_length, frame->payload);
    }
}

#ifndef _WIN32
int dispatch_frame(const Protocol *proto, Socket *_socket, const RecvData *rdata) {
    auto *serv = (Server *) proto->private_data_2;
    auto *conn = (Connection *) _socket->object;
    RecvData dispatch_data{};
    String send_frame{};
    const char *data = rdata->data;
    const uint32_t length = rdata->info.len;
    char buf[SW_WEBSOCKET_HEADER_LEN + SW_WEBSOCKET_CONTROL_FRAME_PAYLOAD_MAX_LEN];
    send_frame.str = buf;
    send_frame.size = sizeof(buf);

    Frame ws;
    if (!decode(&ws, const_cast<char *>(data), length)) {
        return SW_ERR;
    }

    // RFC 6455 §5.2: a reserved opcode or RSV bit fails the connection. RSV1 is only valid on the first fragment
    // of a message, and only when permessage-deflate was negotiated during the handshake (RFC 7692 §6).
    if ((ws.header.OPCODE > OPCODE_BINARY && !is_control_frame(ws.header.OPCODE)) || ws.header.RSV2 ||
        ws.header.RSV3 ||
        (ws.header.RSV1 && (!conn->websocket_compression || ws.header.OPCODE == OPCODE_CONTINUATION))) {
        swoole_warning("invalid websocket frame[opcode=%u, rsv1=%u, rsv2=%u, rsv3=%u]. remote_addr=%s:%d",
                       ws.header.OPCODE,
                       ws.header.RSV1,
                       ws.header.RSV2,
                       ws.header.RSV3,
                       conn->info.get_addr(),
                       conn->info.get_port());
        return SW_ERR;
    }

    String *frame_buffer;
    int frame_length;
    ListenPort *port;

    size_t offset;
    switch (ws.header.OPCODE) {
    case OPCODE_CONTINUATION:
        frame_buffer = conn->websocket_buffer;
        if (frame_buffer == nullptr) {
            swoole_warning("bad frame[opcode=0]. remote_addr=%s:%d", conn->info.get_addr(), conn->info.get_port());
            return SW_ERR;
        }
        offset = length - ws.payload_length;
        frame_length = length - offset;
        port = serv->get_port_by_fd(conn->fd);
        // frame data overflow
        if (frame_buffer->length + frame_length > port->protocol.package_max_length) {
            swoole_warning(
                "websocket frame is too big, remote_addr=%s:%d", conn->info.get_addr(), conn->info.get_port());
            return SW_ERR;
        }
        // merge incomplete data
        frame_buffer->append(data + offset, frame_length);
        // frame is finished, do dispatch
        if (ws.header.FIN) {
            dispatch_data.info.ext_flags = frame_buffer->offset | FLAG_FIN;
            dispatch_data.info.len = frame_buffer->length;
            dispatch_data.data = frame_buffer->str;
            // In BASE mode the callback runs synchronously and may close the connection, which frees
            // conn->websocket_buffer, so detach it before dispatching.
            conn->websocket_buffer = nullptr;
            Server::dispatch_task(proto, _socket, &dispatch_data);
            delete frame_buffer;
        }
        break;

    case OPCODE_TEXT:
    case OPCODE_BINARY: {
        offset = length - ws.payload_length;
        uint16_t ext_flags = get_ext_flags(ws.header.OPCODE, ws.get_flags());
        if (!ws.header.FIN) {
            if (conn->websocket_buffer) {
                swoole_warning("merging incomplete frame, bad request. remote_addr=%s:%d",
                               conn->info.get_addr(),
                               conn->info.get_port());
                return SW_ERR;
            }
            conn->websocket_buffer = new String(data + offset, length - offset);
            conn->websocket_buffer->offset = ext_flags;
        } else {
            dispatch_data.info.ext_flags = ext_flags;
            dispatch_data.info.len = length - offset;
            dispatch_data.data = data + offset;
            Server::dispatch_task(proto, _socket, &dispatch_data);
        }
        break;
    }
    case OPCODE_PING:
    case OPCODE_PONG:
        if (ws.payload_length > SW_WEBSOCKET_CONTROL_FRAME_PAYLOAD_MAX_LEN) {
            swoole_warning("%s frame application data is too big. remote_addr=%s:%d",
                           ws.header.OPCODE == OPCODE_PING ? "ping" : "pong",
                           conn->info.get_addr(),
                           conn->info.get_port());
            return SW_ERR;
        } else if (ws.payload_length == 0) {
            dispatch_data.data = nullptr;
            dispatch_data.info.len = 0;
        } else {
            // The header may carry a non-minimal extended length, so derive the offset from the parsed payload.
            offset = length - ws.payload_length;
            dispatch_data.info.len = length - offset;
            dispatch_data.data = dispatch_data.info.len == 0 ? nullptr : data + offset;
        }
        dispatch_data.info.ext_flags = get_ext_flags(ws.header.OPCODE, ws.get_flags());
        Server::dispatch_task(proto, _socket, &dispatch_data);
        break;

    case OPCODE_CLOSE:
        if (ws.payload_length > SW_WEBSOCKET_CONTROL_FRAME_PAYLOAD_MAX_LEN) {
            return SW_ERR;
        }

        if (!conn->is_websocket_status(STATUS_CLOSING)) {
            // Dispatch the frame with the same format of message frame
            offset = length - ws.payload_length;
            dispatch_data.info.ext_flags = get_ext_flags(ws.header.OPCODE, ws.get_flags());
            dispatch_data.info.len = length - offset;
            dispatch_data.data = data + offset;
            // The reply must be built before dispatching: in BASE mode the callback runs synchronously and may
            // close the connection, which releases the buffer that `data` points to.
            send_frame.str[0] = 0x88;  // FIN | OPCODE: WEBSOCKET_OPCODE_CLOSE
            send_frame.str[1] = ws.payload_length;
            // Get payload and return it as it is
            memcpy(send_frame.str + SW_WEBSOCKET_HEADER_LEN, data + length - ws.payload_length, ws.payload_length);
            send_frame.length = SW_WEBSOCKET_HEADER_LEN + ws.payload_length;

            Server::dispatch_task(proto, _socket, &dispatch_data);

            // Client attempt to close
            if (conn->active) {
                _socket->send(send_frame.str, send_frame.length, 0);
            }
        } else {
            // Server attempt to close, frame sent by swoole_websocket_server->disconnect()
            conn->websocket_status = 0;
        }

        return SW_ERR;

    default:
        swoole_warning("unknown opcode [%d]", ws.header.OPCODE);
        break;
    }
    return SW_OK;
}
#endif  // _WIN32
}  // namespace websocket
}  // namespace swoole
