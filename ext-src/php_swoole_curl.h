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

#pragma once

#include "php_swoole_cxx.h"

#ifdef SW_USE_CURL
#include "swoole_util.h"

// Keep the legacy PHP macros used by the bundled curl sources local to the curl bridge.
#if PHP_VERSION_ID >= 80600
#ifndef XtOffsetOf
#define XtOffsetOf(type, member) offsetof(type, member)
#endif
#ifndef INI_STR
#define INI_STR(name) zend_ini_string_literal(name)
#endif
#endif

SW_EXTERN_C_BEGIN
#include <curl/curl.h>
#include <curl/multi.h>
#if PHP_VERSION_ID >= 80400
#include "thirdparty/php84/curl/curl_private.h"
#else
#include "thirdparty/php/curl/curl_private.h"
#endif
SW_EXTERN_C_END

#if LIBCURL_VERSION_NUM < 0x073800
#error "require cURL version 7.56.0 or later"
#endif

#include <unordered_set>

#ifdef _WIN32
#include "swoole_iocp.h"
#endif

CURLcode swoole_curl_easy_perform(CURL *cp);
bool swoole_curl_is_coroutine_handle(const php_curl *ch);
php_curl *swoole_curl_get_handle(zval *zid, bool exclusive = true, bool required = true);
void swoole_curl_easy_reset(CURL *curl);

namespace swoole {
namespace curl {

class Multi;
#ifdef _WIN32
struct IocpOperation;
#endif

struct Socket {
    Multi *multi;
#ifdef _WIN32
    IocpOperation *operation;
#else
    network::Socket *socket;
#endif
    int bitmask;
    curl_socket_t sockfd;
    int action;
    bool deleted;

    Socket()
        : multi(nullptr),
#ifdef _WIN32
          operation(nullptr),
#else
          socket(nullptr),
#endif
          bitmask(0),
          sockfd(CURL_SOCKET_BAD),
          action(CURL_POLL_NONE),
          deleted(false) {}
};

struct Handle {
    CURL *cp;
    Multi *multi;
    curl_slist *resolve;
    /**
     * This is only for the swoole_curl_easy_perform function,
     * and it has a one-to-one relationship with the curl handle.
     * It must be destroyed when the curl handle is released.
     */
    Multi *easy_multi;

    explicit Handle(CURL *_cp) {
        cp = _cp;
        multi = nullptr;
        resolve = nullptr;
        easy_multi = nullptr;
    }

    ~Handle() {
        clear_resolve();
    }

    void clear_resolve() {
        if (resolve) {
            curl_easy_setopt(cp, CURLOPT_RESOLVE, nullptr);
            curl_slist_free_all(resolve);
            resolve = nullptr;
        }
    }

    void set_resolve(curl_slist *resolve_) {
        clear_resolve();
        resolve = resolve_;
        curl_easy_setopt(cp, CURLOPT_RESOLVE, resolve);
    }
};

void minit();
Handle *get_handle(CURL *cp);
Handle *create_handle(CURL *ch);
void destroy_handle(CURL *ch);
void prepare_resolve(Handle *handle);

struct Selector {
    bool timer_callback = false;
    bool executing = false;
    std::unordered_set<Socket *> active_sockets;
    std::unordered_set<Socket *> release_sockets;
};

class Multi {
    CURLM *multi_handle_;
    TimerNode *timer = nullptr;
    long timeout_ms_ = 0;
    Coroutine *co = nullptr;
    int running_handles_ = 0;
    bool defer_callback = false;
    /**
     * When defer_callback is true, a deferred resume holding `this` is queued in the reactor.
     * release() then only marks the object instead of deleting it, and the queued callback
     * performs the deletion on entry.
     */
    bool released = false;
    Selector selector;
    std::unordered_map<curl_socket_t, Socket *> sockets;

    CURLcode read_info() const;

#ifdef _WIN32
    int post_event(Socket *curl_socket);
    void cancel_event(IocpOperation *operation);
#endif
    void release_socket(Socket *curl_socket);
    void try_free_socket(Socket *curl_socket);
    int set_event(void *socket_ptr, curl_socket_t sockfd, int action);
    int del_event(void *socket_ptr, curl_socket_t sockfd);
    CURLMcode selector_finish();
    CURLMcode selector_poll();
    void selector_prepare();

    bool wait_event() const {
        return timer || !sockets.empty();
    }

    void add_timer(long timeout_ms) {
        if (timer && swoole_timer_is_available()) {
            swoole_timer_del(timer);
        }
        timeout_ms_ = timeout_ms;
        timer = swoole_timer_add(timeout_ms, false, [this](Timer *_timer, TimerNode *tnode) {
            timer = nullptr;
            callback(nullptr, 0);
        });
    }

    void del_timer() {
        if (timer && swoole_timer_is_available()) {
            swoole_timer_del(timer);
            timeout_ms_ = -1;
            timer = nullptr;
        }
    }

    void set_timer() {
        long _timeout_ms = 0;
        curl_multi_timeout(multi_handle_, &_timeout_ms);
        handle_timeout(multi_handle_, _timeout_ms, this);
    }

  public:
    Multi();
    ~Multi();

    /**
     * Free the Multi object. If a deferred resume is still queued (defer_callback == true),
     * only mark the object; the queued callback deletes it, so the callback never dereferences
     * a freed pointer.
     *
     * Precondition: no coroutine may be suspended in select() on this object (co == nullptr).
     * Otherwise the queued callback would skip the resume, leaving the coroutine suspended
     * until its yield timeout wakes it up to touch freed memory.
     */
    void release() {
        assert(!co);
        if (defer_callback) {
            released = true;
        } else {
            delete this;
        }
    }

    CURLM *get_multi_handle() const {
        return multi_handle_;
    }

    int get_running_handles() const {
        return running_handles_;
    }

    CURLMcode add_handle(Handle *handle);
    CURLMcode remove_handle(Handle *handle);

    CURLMcode perform();

    int get_event(int action) {
        switch (action) {
        case CURL_POLL_IN:
            return SW_EVENT_READ;
        case CURL_POLL_OUT:
            return SW_EVENT_WRITE;
        case CURL_POLL_INOUT:
            return SW_EVENT_READ | SW_EVENT_WRITE;
        default:
            return 0;
        }
    }

    Coroutine *check_bound_co() {
        if (co) {
            Coroutine::set_socket_bound_cid(co->get_cid());
            swoole_fatal_error(SW_ERROR_CO_HAS_BEEN_BOUND,
                               "This cURL handle is currently executing in coroutine#%" PRId64 ", cannot be operated",
                               co->get_cid());
            return nullptr;
        }
        return Coroutine::get_current_safe();
    }

    CURLcode exec(Handle *handle);
    long select(php_curlm *mh, double timeout = -1);
    void callback(Socket *curl_socket, int bitmask, int sockfd = -1);

    static int cb_readable(Reactor *reactor, Event *event);
    static int cb_writable(Reactor *reactor, Event *event);
    static int cb_error(Reactor *reactor, Event *event);
    static int handle_socket(CURL *easy, curl_socket_t s, int action, void *userp, void *socketp);
    static int handle_timeout(CURLM *multi, long timeout_ms, void *userp);
};
};  // namespace curl
}  // namespace swoole
#endif
