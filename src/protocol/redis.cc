/*
 +----------------------------------------------------------------------+
 | Swoole                                                               |
 +----------------------------------------------------------------------+
 | Copyright (c) 2012-2015 The Swoole Group                             |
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
#include "swoole_server.h"
#include "swoole_redis.h"

#include <new>

namespace swoole {
namespace redis {

const char *get_number(const char *p, const char *pe, int *_ret) {
    // p points at the type byte ('*', '$' or ':'); the number must be followed by CRLF inside [p, pe).
    const char *q = p + 1;
    bool negative = false;
    if (q < pe && *q == '-') {
        negative = true;
        q++;
    }
    if (q >= pe || *q < '0' || *q > '9') {
        return nullptr;
    }
    int64_t value = 0;
    while (q < pe && *q >= '0' && *q <= '9') {
        value = value * 10 + (*q - '0');
        if (value > INT32_MAX) {
            return nullptr;
        }
        q++;
    }
    if (pe - q < SW_CRLF_LEN || memcmp(q, SW_CRLF, SW_CRLF_LEN) != 0) {
        return nullptr;
    }
    *_ret = static_cast<int>(negative ? -value : value);
    return q + SW_CRLF_LEN;
}

#ifndef _WIN32
// Offsets are relative to the current command, so buffer growth and pipeline compaction need no fixups.
struct RequestState {
    size_t offset = 0;
    size_t scanned = 0;        // Bytes already checked for LF in the current numeric line.
    int remaining = -1;        // -1 until the array length is known.
    uint32_t bulk_length = 0;  // Includes the trailing CRLF, even for an empty bulk string.
};

// Returns one request's length, zero for an incomplete request, or SW_ERR for malformed/oversized input.
static ssize_t get_request_length(const char *data, size_t length, size_t limit, RequestState &saved) {
    // Keep progress local while parsing complete arguments. Only an incomplete command needs a checkpoint.
    RequestState state = saved;
    const char *p = data + state.offset;
    const char *end = data + length;
    while (p < end) {
        if (!state.bulk_length) {
            const char type = *p;
            int value;
            // Most array counts and short bulk lengths fit in a single digit.
            if (end - p >= 4 && p[1] >= '0' && p[1] <= '9' && memcmp(p + 2, SW_CRLF, SW_CRLF_LEN) == 0) {
                value = p[1] - '0';
                p += 4;
            } else {
                // Wait for LF before converting a split number. A trailing LF already guarantees one.
                const char *scan = p + state.scanned;
                if (end[-1] != '\n' && !memchr(scan, '\n', end - scan)) {
                    state.scanned = end - p;
                    break;
                }
                p = get_number(p, end, &value);
                if (!p) {
                    return SW_ERR;
                }
            }
            state.scanned = 0;
            if (static_cast<size_t>(p - data) > limit) {
                return SW_ERR;
            }
            if (state.remaining < 0) {
                if (type != '*' || value < 0) {
                    return SW_ERR;
                }
                state.remaining = value;
                if (value == 0) {
                    return p - data;
                }
                continue;
            }

            if (type == '$') {
                if (value < -1) {
                    return SW_ERR;
                }
                if (value >= 0) {
                    state.bulk_length = static_cast<uint32_t>(value) + SW_CRLF_LEN;
                    if (state.bulk_length > limit - (p - data)) {
                        return SW_ERR;
                    }
                }
            } else if (type != ':') {
                return SW_ERR;
            }
        }

        if (state.bulk_length) {
            if (static_cast<size_t>(end - p) < state.bulk_length) {
                break;
            }
            p += state.bulk_length;
            if (memcmp(p - SW_CRLF_LEN, SW_CRLF, SW_CRLF_LEN) != 0) {
                return SW_ERR;
            }
            state.bulk_length = 0;
        }
        if (--state.remaining == 0) {
            return p - data;
        }
    }
    state.offset = p - data;
    saved = state;
    return length >= limit ? SW_ERR : 0;
}

int recv_packet(Protocol *protocol, Connection *conn, String *buffer) {
    auto *socket = conn->socket;
    RequestState local;
    auto *state = conn->object ? static_cast<RequestState *>(conn->object) : &local;
    bool parse_buffer = socket->skip_recv;
    socket->skip_recv = 0;

    while (true) {
        if (!parse_buffer) {
            if (buffer->length == buffer->size) {
                if (buffer->size >= protocol->package_max_length) {
                    swoole_warning("Package is too big. package_length=%zu", buffer->length);
                    return SW_ERR;
                }
                const size_t size = buffer->size >= protocol->package_max_length / 2
                                        ? protocol->package_max_length
                                        : std::min(swoole_size_align(buffer->size * 2, swoole_pagesize()),
                                                   static_cast<size_t>(protocol->package_max_length));
                buffer->extend(size);
            }

            ssize_t n = socket->recv(buffer->str + buffer->length, buffer->size - buffer->length, 0);
            if (n < 0) {
                switch (socket->catch_read_error(errno)) {
                case SW_ERROR:
                    swoole_sys_warning("recv from socket#%d failed", conn->fd);
                    return SW_OK;
                case SW_CLOSE:
                    return SW_ERR;
                default:
                    return SW_OK;
                }
            }
            if (n == 0) {
                return SW_ERR;
            }
            buffer->length += n;
        }
        parse_buffer = false;

        size_t consumed = 0;
        while (consumed < buffer->length) {
            const auto length = get_request_length(
                buffer->str + consumed, buffer->length - consumed, protocol->package_max_length, *state);
            if (length < 0) {
                swoole_warning("redis protocol error or package too big");
                return SW_ERR;
            }
            if (length == 0) {
                // Only fragmented commands need persistent state. The reactor frees it on connection close.
                if (state == &local) {
                    void *storage = sw_malloc(sizeof(RequestState));
                    if (!storage) {
                        return SW_ERR;
                    }
                    state = new (storage) RequestState(local);
                    conn->object = state;
                }
                break;
            }
            // The callback can pause reception or close the connection and free its parser.
            *state = {};
            RecvData data{};
            data.data = buffer->str + consumed;
            data.info.len = length;
            consumed += length;
            if (protocol->onPackage(protocol, socket, &data) < 0) {
                return SW_ERR;
            }
            if (socket->removed || !conn->can_receive()) {
                // The callback may close the connection synchronously and release its receive buffer.
                if (socket->recv_buffer == buffer) {
                    buffer->reduce(consumed);
                    socket->skip_recv = buffer->length > 0;
                }
                return SW_OK;
            }
        }
        // Compact only once per receive, retaining the incomplete tail for the next read.
        buffer->reduce(consumed);
        if (buffer->length == 0) {
            return SW_OK;
        }
    }
}
#endif  // _WIN32

void format_nil(String *buf) {
    buf->append(SW_STRL(SW_REDIS_RETURN_NIL));
}

void format(String *buf, ReplyType type, const std::string &value) {
    if (type == REPLY_STATUS) {
        if (value.empty()) {
            buf->append(SW_STRL("+OK\r\n"));
        } else {
            buf->format("+%.*s\r\n", value.length(), value.c_str());
        }
    } else if (type == REPLY_ERROR) {
        if (value.empty()) {
            buf->append(SW_STRL("-ERR\r\n"));
        } else {
            buf->format("-%.*s\r\n", value.length(), value.c_str());
        }
    } else if (type == REPLY_STRING) {
        // Empty bulk strings are valid RESP values and still require their length and CRLF.
        buf->format("$%zu\r\n", value.length());
        buf->append({value, SW_CRLF});
    }
}

void format(String *buf, ReplyType type, int64_t value) {
    buf->format(":%" PRId64 "\r\n", value);
}

std::vector<std::string> parse(const char *data, size_t len) {
    int state = STATE_RECEIVE_TOTAL_LINE;

    const char *p = data;
    const char *pe = p + len;
    const char *q;
    int ret;
    int length = 0;

    std::vector<std::string> result;
    if (len == 0) {
        return result;
    }
    do {
        switch (state) {
        case STATE_RECEIVE_TOTAL_LINE:
            if (*p == '*' && ((q = get_number(p, pe, &ret)))) {
                p = q;
                state = STATE_RECEIVE_LENGTH;
                break;
            }
            /* no break */

        case STATE_RECEIVE_LENGTH:
            if (*p == '$' && ((q = get_number(p, pe, &ret)))) {
                p = q;
                if (ret < 0) {
                    break;
                }
                length = ret;
                state = STATE_RECEIVE_STRING;
                break;
            }
            // integer
            else if (*p == ':' && ((q = get_number(p, pe, &ret)))) {
                p = q;
                result.push_back(std::to_string(ret));
                break;
            }
            /* no break */

        case STATE_RECEIVE_STRING:
            if (pe - p < static_cast<ptrdiff_t>(length) + SW_CRLF_LEN) {
                return result;
            }
            result.emplace_back(p, length);
            p += length + SW_CRLF_LEN;
            state = STATE_RECEIVE_LENGTH;
            break;

        default:
            break;
        }
    } while (p < pe);

    return result;
}
}  // namespace redis
}  // namespace swoole
