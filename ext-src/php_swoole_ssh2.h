#pragma once

#include "php_swoole_cxx.h"
#include "php_swoole_ssh2_def.h"

#include <libssh2.h>
#include <libssh2_sftp.h>
#include <libssh2_publickey.h>

#if LIBSSH2_VERSION_NUM < 0x010900
#error "Swoole SSH2 support requires libssh2 1.9.0 or newer"
#endif

typedef struct _php_ssh2_session_data {
    /* Userspace callback functions */
    zval *ignore_cb;
    zval *debug_cb;
    zval *macerror_cb;
    zval *disconnect_cb;

    SocketImpl *socket;

    /* Keyboard-interactive password for the in-flight auth attempt. This lives
     * on the session so concurrent coroutines cannot overwrite callback state. */
    const char *kbd_password;
    size_t kbd_password_len;

#ifdef PHP_SSH2_AGENT_AUTH
    /* In-flight ssh-agent handle during libssh2_agent_userauth(), freed before
     * libssh2_session_free() if the session is disconnected while waiting. */
    LIBSSH2_AGENT *agent;
#endif
} php_ssh2_session_data;

// Block directions describe the most recent libssh2 call. Query them after each EAGAIN,
// since one operation can switch between writing and reading while it is retried.
static inline swoole::EventType ssh2_get_event_type(LIBSSH2_SESSION *session) {
    int dir = libssh2_session_block_directions(session);
    if (dir & LIBSSH2_SESSION_BLOCK_OUTBOUND) {
        return SW_EVENT_WRITE;
    } else {
        return SW_EVENT_READ;
    }
}

static inline SocketImpl *ssh2_get_socket(LIBSSH2_SESSION *session) {
    auto session_data = (php_ssh2_session_data **) libssh2_session_abstract(session);
    return (*session_data)->socket;
}

class ResourceGuard {
    zval zres_;

  public:
    ResourceGuard(zval *zres) {
        zval_addref_p(zres);
        zres_ = *zres;
    }
    ~ResourceGuard() {
        zval_ptr_dtor(&zres_);
    }
};

struct php_ssh2_poll_state {
    swoole::Coroutine *co;
    SocketImpl *socket;
    swoole::EventType event;
    bool closing;
    bool release_on_return;

    bool owns_wait() const {
        return co && swoole_event_is_available() && socket->get_bound_co(event) == co;
    }
};

static inline int ssh2_async_call(LIBSSH2_SESSION *session,
                                  const std::function<int(void)> &fn,
                                  double timeout = 0,
                                  bool *timeout_event = nullptr,
                                  php_ssh2_poll_state *poll_state = nullptr) {
    auto socket = ssh2_get_socket(session);

    if (timeout_event) {
        *timeout_event = false;
    }

    socket->check_bound_co(SW_EVENT_READ);
    socket->check_bound_co(SW_EVENT_WRITE);

    int rc = 0;
    while (1) {
        rc = fn();
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            const auto event = ssh2_get_event_type(session);
            if (poll_state) {
                poll_state->co = swoole::Coroutine::get_current();
                poll_state->socket = socket;
                poll_state->event = event;
            }
            const bool ready = socket->poll(event, timeout);
            if (poll_state) {
                poll_state->co = nullptr;
                // The closer may have cancelled the poll or raced with a ready completion.
                if (poll_state->closing) {
                    return LIBSSH2_ERROR_SOCKET_NONE;
                }
            }
            if (!ready) {
                if (timeout_event) {
                    *timeout_event = socket->is_timedout();
                }
                return LIBSSH2_ERROR_SOCKET_NONE;
            }
            continue;
        }
        break;
    }
    return rc;
}

template <typename T>
static inline T *ssh2_async_call_ex(LIBSSH2_SESSION *session, const std::function<T *(void)> &fn) {
    auto socket = ssh2_get_socket(session);

    socket->check_bound_co(SW_EVENT_READ);
    socket->check_bound_co(SW_EVENT_WRITE);

    T *handle;
    while (1) {
        handle = fn();
        if (handle) {
            return handle;
        }
        if (libssh2_session_last_errno(session) == LIBSSH2_ERROR_EAGAIN && socket->poll(ssh2_get_event_type(session))) {
            // A retry can return NULL without setting an error, so clear the EAGAIN first as libssh2's own wait does
            libssh2_session_set_last_error(session, LIBSSH2_ERROR_NONE, NULL);
            continue;
        }
        break;
    }
    return nullptr;
}

static inline int ssh2_release_call(LIBSSH2_SESSION *session, const std::function<int(void)> &fn, double timeout = 0) {
    auto socket = ssh2_get_socket(session);

    if (socket->has_bound()) {
        return fn();
    }
    if (swoole_coroutine_is_in()) {
        return ssh2_async_call(session, fn, timeout);
    }
    if (EG(flags) & EG_FLAGS_IN_SHUTDOWN) {
        return fn();
    }

    double release_timeout = timeout > 0 ? timeout : socket->get_timeout(SW_TIMEOUT_READ);
    if (release_timeout <= 0) {
        release_timeout = SW_SOCKET_DEFAULT_READ_TIMEOUT;
    }

    double timeout_ms_value = release_timeout * 1000;
    long timeout_ms = timeout_ms_value >= LONG_MAX ? LONG_MAX : static_cast<long>(timeout_ms_value);
    if (timeout_ms == 0) {
        timeout_ms = 1;
    }

    int blocking = libssh2_session_get_blocking(session);
    long session_timeout = libssh2_session_get_timeout(session);

    libssh2_session_set_timeout(session, timeout_ms);
    libssh2_session_set_blocking(session, 1);
    int rc = fn();
    libssh2_session_set_blocking(session, blocking);
    libssh2_session_set_timeout(session, session_timeout);

    return rc;
}

static inline int ssh2_release_channel(LIBSSH2_SESSION *session, LIBSSH2_CHANNEL *channel, double timeout = 0) {
    return ssh2_release_call(session, [&]() { return libssh2_channel_free(channel); }, timeout);
}
