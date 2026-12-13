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

#pragma once

#include "php_swoole_server.h"
#include "php_swoole_http.h"

#include "swoole_mime_type.h"

#ifndef _WIN32
#include <new>
#endif

bool swoole_http_server_onBeforeRequest(swoole::http::Context *ctx);
void swoole_http_server_onAfterResponse(swoole::http::Context *ctx);
bool swoole_http_server_can_cache_session_addr(const swoole::Server *server);
void swoole_http_server_populate_ip_and_port(
    swoole::Server *server, HashTable *ht, swoole::Connection *conn, swoole::SessionId session_id, bool keepalive);

int swoole_websocket_onMessage(swoole::Server *serv, swoole::RecvData *req);
int swoole_websocket_onHandshake(swoole::Server *serv, swoole::ListenPort *port, swoole::http::Context *ctx);
void swoole_websocket_onBeforeHandshakeResponse(swoole::http::Context *ctx);
void swoole_websocket_onOpen(swoole::http::Context *ctx);
void swoole_websocket_onRequest(swoole::http::Context *ctx);
bool swoole_websocket_handshake(swoole::http::Context *ctx);

int swoole_http2_server_parse(const std::shared_ptr<swoole::http2::Session> &client, const char *buf);
int swoole_http2_server_onReceive(swoole::Server *serv, swoole::Connection *conn, swoole::RecvData *req);
bool swoole_http2_server_call_request(swoole::http::Context *ctx, zend::Callable *cb, zval *args);

std::shared_ptr<swoole::http2::Session> swoole_http2_server_session_new(swoole::SessionId fd);
void swoole_http2_server_session_free(swoole::SessionId fd);
void swoole_http2_server_release_sessions();

bool swoole_http2_server_end(swoole::http::Context *ctx, zend_string *sdata);
bool swoole_http2_server_write(swoole::http::Context *ctx, zend_string *sdata);
bool swoole_http2_server_send_file(swoole::http::Context *ctx, zend_string *file, off_t offset, size_t length);
bool swoole_http2_server_coro_send(swoole::http::Context *ctx, const char *data, size_t length);
// Sends the frames the coroutine server's receive loop queued while nothing owned the connection's writes
void swoole_http2_server_coro_write_queued(SocketImpl *socket);
void swoole_http2_server_send_static_file(swoole::http::Context *ctx);
bool swoole_http2_server_ping(swoole::http::Context *ctx);
bool swoole_http2_server_goaway(swoole::http::Context *ctx, zend_long error_code, zend_string *sdata);

static inline void http_server_add_server_array(HashTable *ht, zend_string *key, const char *value) {
    zval tmp;
    ZVAL_STRING(&tmp, value);
    zend_hash_add_new(ht, key, &tmp);
}

static inline void http_server_add_server_array(HashTable *ht, zend_string *key, const char *value, size_t length) {
    zval tmp;
    ZVAL_STRINGL(&tmp, value, length);
    zend_hash_add_new(ht, key, &tmp);
}

static inline void http_server_add_server_array(HashTable *ht, zend_string *key, zend_long value) {
    zval tmp;
    ZVAL_LONG(&tmp, value);
    zend_hash_add_new(ht, key, &tmp);
}

static inline void http_server_add_server_array(HashTable *ht, zend_string *key, double value) {
    zval tmp;
    ZVAL_DOUBLE(&tmp, value);
    zend_hash_add_new(ht, key, &tmp);
}

static inline void http_server_add_server_array(HashTable *ht, zend_string *key, zend_string *value) {
    zval tmp;
    ZVAL_STR(&tmp, value);
    zend_hash_add_new(ht, key, &tmp);
}

static inline void http_server_add_server_array(HashTable *ht, zend_string *key, zval *value) {
    zend_hash_add_new(ht, key, value);
}

static inline void http_server_set_object_fd_property(zend_object *object,
                                                      const zend::PropertyOffset &property,
                                                      long fd) {
    ZVAL_LONG(OBJ_PROP(object, property.offset()), fd);
}

namespace swoole {
namespace http {

struct RequestProperties {
    zend::PropertyOffset fd{ZEND_STRL("fd")};
    zend::PropertyOffset stream_id{ZEND_STRL("streamId")};
    zend::PropertyOffset header{ZEND_STRL("header")};
    zend::PropertyOffset trailer{ZEND_STRL("trailer")};
    zend::PropertyOffset server{ZEND_STRL("server")};
    zend::PropertyOffset cookie{ZEND_STRL("cookie")};
    zend::PropertyOffset get{ZEND_STRL("get")};
    zend::PropertyOffset files{ZEND_STRL("files")};
    zend::PropertyOffset post{ZEND_STRL("post")};
    zend::PropertyOffset tmpfiles{ZEND_STRL("tmpfiles")};

    void init(zend_class_entry *ce) {
        for (auto *property : {&fd, &stream_id, &header, &trailer, &server, &cookie, &get, &files, &post, &tmpfiles}) {
            property->init(ce);
        }
    }
};

struct ResponseProperties {
    zend::PropertyOffset fd{ZEND_STRL("fd")};
    zend::PropertyOffset header{ZEND_STRL("header")};
    zend::PropertyOffset cookie{ZEND_STRL("cookie")};
    zend::PropertyOffset trailer{ZEND_STRL("trailer")};

    void init(zend_class_entry *ce) {
        for (auto *property : {&fd, &header, &cookie, &trailer}) {
            property->init(ce);
        }
    }
};

extern RequestProperties request_properties;
extern ResponseProperties response_properties;

class HttpSessionCache {
    struct Entry {
        zend::Variable server_addr;
        zend::Variable client_addr;
        std::unique_ptr<Context> idle;
        Context *active = nullptr;  // Borrowed; PHP objects still own the running request.
    };

    static SW_THREAD_LOCAL std::unordered_map<SessionId, Entry> entries;

  public:
    HttpSessionCache() = delete;

    static Context *take_context(SessionId fd) {
        auto it = entries.find(fd);
        if (it == entries.end() || !it->second.idle) {
            return nullptr;
        }
        auto &entry = it->second;
        auto *ctx = entry.idle.release();
        entry.active = ctx;
        ctx->session_cache_member = 1;
        return ctx;
    }

    static void register_context(Context *ctx) {
        if (ctx->session_cache_member || !ctx->keepalive || ctx->parser.upgrade) {
            return;
        }
        auto &entry = entries[ctx->fd];
        if (!entry.active) {
            entry.active = ctx;
            ctx->session_cache_member = 1;
        }
    }

    static bool try_return_context(Context *ctx) {
        if (!ctx->session_cache_member) {
            return false;
        }
        // Close may have removed the entry while PHP retained the Request or Response.
        auto it = entries.find(ctx->fd);
        if (it == entries.end() || it->second.active != ctx) {
            return false;
        }
        it->second.active = nullptr;
        if (!ctx->completed || !ctx->keepalive || ctx->parser.upgrade) {
            return false;
        }

        auto write_buffer = std::move(ctx->write_buffer);
        if (write_buffer) {
            write_buffer->clear();
        }
        ctx->~Context();
        it->second.idle.reset(::new (ctx) Context());
        it->second.idle->write_buffer = std::move(write_buffer);
        return true;
    }

    static void populate_addresses(Server *server, HashTable *ht, Connection *conn, SessionId fd) {
        auto &entry = entries[fd];
        if (Z_ISUNDEF_P(entry.client_addr.ptr())) {
            // Both lookups use the same scratch buffer; copy the first address before resolving the second.
            entry.client_addr = zend::Variable(conn->info.get_addr());
            entry.server_addr = zend::Variable(server->get_local_addr(conn));
        }
        entry.server_addr.add_ref();
        entry.client_addr.add_ref();
        http_server_add_server_array(ht, zend::known_strings.ServerAddr, entry.server_addr.ptr());
        http_server_add_server_array(ht, zend::known_strings.RemoteAddr, entry.client_addr.ptr());
    }

    static void erase(SessionId fd) {
        entries.erase(fd);
    }

    static void clear() {
        entries.clear();
    }
};

}  // namespace http
}  // namespace swoole
