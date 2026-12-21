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
 */

#pragma once

#include "php_swoole_cxx.h"
#include "swoole_socket.h"

#include <algorithm>

namespace swoole {

// Own the buffers referenced by msghdr until the coroutine finishes the receive.
class SocketMessage {
  public:
    enum class Format { Swoole, Sockets };

    explicit SocketMessage(Format format) : format_(format) {}
    SocketMessage(const SocketMessage &) = delete;
    SocketMessage &operator=(const SocketMessage &) = delete;

    bool prepare(zval *message, SocketType type) {
        const bool sockets = format_ == Format::Sockets;
        size_t capacity = sockets ? 8192 : SW_BUFFER_SIZE_BIG;
        size_t control_size = 0;
        if (!message_size(message, "buffer_size", 1, 100 * 1024 * 1024, capacity) ||
            !message_size(message, "controllen", sockets ? 1 : 0, 65536, control_size)) {
            return false;
        }
        if (sockets && !control_size) {
            php_swoole_error(E_WARNING, "controllen is required");
            return false;
        }

        want_name_ = !sockets || zend_hash_str_exists(Z_ARRVAL_P(message), ZEND_STRL("name"));
        peer_.type = type;
        msg_.msg_name = &peer_.addr;
        msg_.msg_namelen = sizeof(peer_.addr);
        payload_ = zend::String(zend_string_alloc(capacity, false), false);
        iov_.iov_base = payload_.val();
        iov_.iov_len = capacity;
        msg_.msg_iov = &iov_;
        msg_.msg_iovlen = 1;
        if (control_size) {
            control_ = zend::String(zend_string_alloc(control_size, false), false);
            msg_.msg_control = control_.val();
            msg_.msg_controllen = control_size;
        }
        return true;
    }

    msghdr *header() {
        return &msg_;
    }

    // Publish only after a successful receive. Destructors in the old array may re-enter PHP.
    void publish(zval *message, size_t bytes) {
        zval result, name, buffers, controls;
        array_init_size(&result, 4);
        if (want_name_ && msg_.msg_namelen) {
            message_address(&name, peer_, format_);
        } else {
            ZVAL_NULL(&name);
        }
        add_assoc_zval(&result, "name", &name);
        if (msg_.msg_control) {
            msg_.msg_controllen = std::min<size_t>(control_.len(), msg_.msg_controllen);
        }
        message_controls(&controls, msg_);
        add_assoc_zval(&result, "control", &controls);

        array_init_size(&buffers, 1);
        if (bytes || format_ == Format::Swoole) {
            // MSG_TRUNC can report a datagram longer than the bytes copied into the buffer.
            payload_.truncate(std::min(payload_.len(), bytes));
            add_next_index_str(&buffers, payload_.detach());
        }
        add_assoc_zval(&result, "iov", &buffers);
        add_assoc_long(&result, "flags", msg_.msg_flags);

        zval old;
        ZVAL_COPY_VALUE(&old, message);
        ZVAL_COPY_VALUE(message, &result);
        zval_ptr_dtor(&old);
    }

  private:
    const Format format_;
    bool want_name_ = false;
    network::Address peer_{};
    zend::String payload_;
    zend::String control_;
    iovec iov_{};
    msghdr msg_{};

    static bool message_size(zval *message, const char *key, zend_long min, zend_long max, size_t &size) {
        zval *value = zend_hash_str_find(Z_ARRVAL_P(message), key, strlen(key));
        if (!value) {
            return true;
        }
        ZVAL_DEREF(value);
        if (Z_TYPE_P(value) != IS_LONG || Z_LVAL_P(value) < min || Z_LVAL_P(value) > max) {
            php_swoole_error(
                E_WARNING, "%s must be an integer between " ZEND_LONG_FMT " and " ZEND_LONG_FMT, key, min, max);
            return false;
        }
        size = static_cast<size_t>(Z_LVAL_P(value));
        return true;
    }

    static void message_address(zval *out, const network::Address &peer, Format format) {
        array_init(out);
        if (format == Format::Sockets) {
            add_assoc_long(out, "family", peer.addr.ss.sa_family);
            add_assoc_string(out, "addr", peer.get_addr());
        } else {
            zend::array_set(out, zend::known_strings.Address, peer.get_addr());
        }
        zend::array_set(out, zend::known_strings.Port, peer.get_port());
        if (format == Format::Sockets && peer.addr.ss.sa_family == AF_INET6) {
            add_assoc_long(out, "flowinfo", peer.addr.inet_v6.sin6_flowinfo);
            add_assoc_long(out, "scope_id", peer.addr.inet_v6.sin6_scope_id);
        }
    }

    static void packet_info(zval *out, int family, const void *addr, unsigned int index) {
        char text[INET6_ADDRSTRLEN] = {};
        inet_ntop(family, addr, text, sizeof(text));
        array_init_size(out, 2);
        add_assoc_string(out, "addr", text);
        add_assoc_long(out, "ifindex", index);
    }

    // Control data may be less aligned than its native structure. Copy only complete values.
    static void decode_control(zval *out, int level, int type, const char *data, size_t length) {
        if (level == IPPROTO_IP) {
#ifdef IP_PKTINFO
            if (type == IP_PKTINFO && length >= sizeof(in_pktinfo)) {
                in_pktinfo packet;
                memcpy(&packet, data, sizeof(packet));
                return packet_info(out, AF_INET, &packet.ipi_addr, packet.ipi_ifindex);
            }
#endif
#ifdef IP_RECVDSTADDR
            if (type == IP_RECVDSTADDR && length >= sizeof(in_addr)) {
                in_addr addr;
                memcpy(&addr, data, sizeof(addr));
                char text[INET_ADDRSTRLEN] = {};
                inet_ntop(AF_INET, &addr, text, sizeof(text));
                ZVAL_STRING(out, text);
                return;
            }
#endif
#ifdef IP_ORIGDSTADDR
            if (type == IP_ORIGDSTADDR && length >= sizeof(sockaddr_in)) {
                network::Address dst{};
                dst.type = SW_SOCK_UDP;
                memcpy(&dst.addr.inet_v4, data, sizeof(sockaddr_in));
                return message_address(out, dst, Format::Swoole);
            }
#endif
        } else if (level == IPPROTO_IPV6) {
#ifdef IPV6_PKTINFO
            if (type == IPV6_PKTINFO && length >= sizeof(in6_pktinfo)) {
                in6_pktinfo packet;
                memcpy(&packet, data, sizeof(packet));
                return packet_info(out, AF_INET6, &packet.ipi6_addr, packet.ipi6_ifindex);
            }
#endif
#ifdef IPV6_ORIGDSTADDR
            if (type == IPV6_ORIGDSTADDR && length >= sizeof(sockaddr_in6)) {
                network::Address dst{};
                dst.type = SW_SOCK_UDP6;
                memcpy(&dst.addr.inet_v6, data, sizeof(sockaddr_in6));
                return message_address(out, dst, Format::Swoole);
            }
#endif
#if defined(IPV6_HOPLIMIT) || defined(IPV6_TCLASS)
            switch (type) {
#ifdef IPV6_HOPLIMIT
            case IPV6_HOPLIMIT:
#endif
#ifdef IPV6_TCLASS
            case IPV6_TCLASS:
#endif
                if (length >= sizeof(int)) {
                    int value;
                    memcpy(&value, data, sizeof(value));
                    ZVAL_LONG(out, value);
                    return;
                }
            }
#endif
        }
        ZVAL_STRINGL(out, data, length);
    }

    static void message_controls(zval *out, msghdr &msg) {
        array_init(out);
        if (!msg.msg_control || !msg.msg_controllen) {
            return;
        }
        const auto *end = static_cast<const char *>(msg.msg_control) + msg.msg_controllen;
#ifdef _WIN32
        WSAMSG native = {};
        native.Control.buf = static_cast<char *>(msg.msg_control);
        native.Control.len = static_cast<ULONG>(msg.msg_controllen);
        const size_t header = WSA_CMSG_LEN(0);
        for (auto *cmsg = WSA_CMSG_FIRSTHDR(&native); cmsg; cmsg = WSA_CMSG_NXTHDR(&native, cmsg)) {
#else
        const size_t header = CMSG_LEN(0);
        for (auto *cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
#endif
            const auto *start = reinterpret_cast<const char *>(cmsg);
            if (cmsg->cmsg_len < header || cmsg->cmsg_len > static_cast<size_t>(end - start)) {
                msg.msg_flags |= MSG_CTRUNC;
                break;
            }
            zval item, data;
            array_init_size(&item, 3);
            add_assoc_long(&item, "level", cmsg->cmsg_level);
            add_assoc_long(&item, "type", cmsg->cmsg_type);
            decode_control(&data, cmsg->cmsg_level, cmsg->cmsg_type, start + header, cmsg->cmsg_len - header);
            add_assoc_zval(&item, "data", &data);
            add_next_index_zval(out, &item);
        }
    }
};
}  // namespace swoole
