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
  |         Twosee  <twose@qq.com>                                       |
  +----------------------------------------------------------------------+
*/

#pragma once

#include "swoole_socket.h"

#ifndef _WIN32
#include <netdb.h>
#endif

namespace swoole {
struct SendData {
    DataHead info;
    const char *data;
};

struct RecvData {
    DataHead info;
    const char *data;

    SessionId session_id() const {
        return info.fd;
    }

    uint32_t length() const {
        return info.len;
    }
};

struct PacketLength {
    const char *buf;
    uint32_t buf_size;
    uint32_t header_len;
};

struct WebSocketFrameSettings {
    bool in_server;                 // server or client
    bool mask = true;               // enable websocket mask
    bool open_ping_frame = false;   // handle websocket ping frame by user
    bool open_pong_frame = false;   // handle websocket pong frame by user
    bool open_close_frame = false;  // handle websocket close frame by user
    /**
     * The default value is false, which means that websocket frame data compression is not enabled.
     * If supported by `zlib` or other compression libraries, the client can accept compressed data
     * (depending on whether the `Sec-Websocket-Extensions` header contains `permessage-deflate`)
     */
    bool compression = false;
};

struct WebSocketSettings : WebSocketFrameSettings {
    std::string protocol;  // with `Sec-WebSocket-Protocol` HTTP Header
};

enum class PackageLengthStatus {
    OK,         // PacketLength result is the full packet length
    NEED_MORE,  // the header is incomplete, more data is required
    MALFORMED,  // get_package_length() rejected the data
    TOO_LARGE,  // the length exceeds package_max_length
};

struct Protocol {
    typedef ssize_t (*LengthFunc)(const Protocol *, network::Socket *, PacketLength *pl);
    /* one package: eof check */
    bool split_by_eof;

    char package_eof[SW_DATA_EOF_MAXLEN];
    uint8_t package_eof_len;

    char package_length_type;
    uint8_t package_length_size;
    uint16_t package_length_offset;
    uint16_t package_body_offset;
    uint32_t package_max_length;

    void *private_data_1;
    void *private_data_2;

    /**
     * callback this function when a complete data packet is received
     */
    int (*onPackage)(const Protocol *, network::Socket *, const RecvData *);
    /**
     * parse the length value in the received data
     * @return 0: more data needs to be received
     * @return -1: abnormal value, connection should be closed
     * @return >0: the length of the data packet
     */
    LengthFunc get_package_length;
    uint8_t (*get_package_length_size)(network::Socket *);

    // Set a non-empty delimiter. Leave the existing delimiter intact on failure.
    bool set_package_eof(const char *eof, size_t length);

    int recv_with_eof_protocol(network::Socket *socket, String *buffer) const;
    int recv_with_length_protocol(network::Socket *socket, String *buffer) const;
    int recv_split_by_eof(network::Socket *socket, String *buffer) const;

    /**
     * Pure framing helpers shared by the server, the async/sync clients and coroutine sockets.
     * resolve_package_length: parse the header in buf. On NEED_MORE, *header_len is updated when the length
     * function asked for a longer header (0 keeps the previous value).
     */
    PackageLengthStatus resolve_package_length(network::Socket *socket,
                                               const char *buf,
                                               size_t len,
                                               ssize_t *package_length,
                                               uint32_t *header_len = nullptr) const;
    /**
     * @return the offset just past the first EOF in buf, or -1 if there is none.
     */
    ssize_t find_eof_end(const char *buf, size_t len) const;
    /**
     * @return the next buffer size when an EOF-delimited packet filled the buffer, capped by package_max_length.
     */
    size_t next_eof_buffer_size(size_t size) const;

    static ssize_t default_length_func(const Protocol *protocol, network::Socket *socket, PacketLength *pl);
};

namespace detail {
// Keep the scan position local to one receive. String::offset records consumed packets.
inline ssize_t find_eof_incremental(const Protocol &protocol, const String &buffer, size_t &scan_offset) {
    if (buffer.length < protocol.package_eof_len) {
        return -1;
    }
    const auto end = protocol.find_eof_end(buffer.str + scan_offset, buffer.length - scan_offset);
    if (end >= 0) {
        return scan_offset + end;
    }
    // Only the last delimiter_length - 1 bytes can start a match spanning the next read.
    scan_offset = buffer.length - protocol.package_eof_len + 1;
    return -1;
}
}  // namespace detail
}  // namespace swoole

#ifdef __BYTE_ORDER
#define SW_BYTE_ORDER __BYTE_ORDER
#elif defined(_BYTE_ORDER)
#define SW_BYTE_ORDER _BYTE_ORDER
#elif defined(BYTE_ORDER)
#define SW_BYTE_ORDER BYTE_ORDER
#elif defined(_WIN32)
// Windows on x86/x64/ARM is always little-endian
#define SW_BYTE_ORDER 1234
#else
#error "Unable to determine machine byte order"
#endif

#ifdef __LITTLE_ENDIAN
#define SW_LITTLE_ENDIAN __LITTLE_ENDIAN
#elif defined(_LITTLE_ENDIAN)
#define SW_LITTLE_ENDIAN _LITTLE_ENDIAN
#elif defined(LITTLE_ENDIAN)
#define SW_LITTLE_ENDIAN LITTLE_ENDIAN
#elif defined(_WIN32)
#define SW_LITTLE_ENDIAN 1234
#else
#error "No LITTLE_ENDIAN macro"
#endif

static sw_inline uint16_t swoole_swap_endian16(uint16_t x) {
    return (((x & 0xff) << 8) | ((x & 0xff00) >> 8));
}

static sw_inline uint32_t swoole_swap_endian32(uint32_t x) {
    return (((x & 0xff) << 24) | ((x & 0xff00) << 8) | ((x & 0xff0000) >> 8) | ((x & 0xff000000) >> 24));
}

static sw_inline uint64_t swoole_swap_endian64(uint64_t x) {
    return (((x & 0xff) << 56) | ((x & 0xff00) << 40) | ((x & 0xff0000) << 24) | ((x & 0xff000000) << 8) |
            ((x & 0xff00000000) >> 8) | ((x & 0xff0000000000) >> 24) | ((x & 0xff000000000000) >> 40) |
            ((x & 0xff00000000000000) >> 56));
}

int64_t swoole_unpack(char type, const void *data);
uint64_t swoole_hton64(uint64_t value);
uint64_t swoole_ntoh64(uint64_t value);

void swoole_dump_ascii(const char *data, size_t size);
void swoole_dump_bin(const uchar *data, char type, size_t size);
void swoole_dump_hex(const uchar *data, size_t outlen);

// Write digits at the end of buf without a terminator. Return the digit count, or zero on failure.
static sw_inline size_t swoole_dec2hex(uint64_t value, unsigned base, char *buf, size_t size) {
    static constexpr char digits[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    if (sw_unlikely(base < 2 || base > 36)) {
        return 0;
    }
    size_t pos = size;
    do {
        if (pos == 0) {
            return 0;
        }
        buf[--pos] = digits[value % base];
        value /= base;
    } while (value);
    return size - pos;
}

std::unique_ptr<char[]> swoole_dec2hex(uint64_t value, unsigned base);
ulong_t swoole_hex2dec(const char *hex, size_t *parsed_bytes);
int swoole_type_size(char type);
