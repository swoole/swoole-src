#pragma once

#include "php_swoole_cxx.h"
#include "php_swoole_ssh2_def.h"

#include <unordered_map>
#include <vector>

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

    /* SFTP handles libssh2 still owns, mapped to their SFTP session. They are released before the session is freed
     * because libssh2_sftp_shutdown() and libssh2_session_free() do not free them. */
    std::unordered_map<LIBSSH2_SFTP_HANDLE *, LIBSSH2_SFTP *> *sftp_handles;

    /* Channel that owns a partly sent libssh2 transport packet (session->packet.olen != 0).
     * libssh2 1.11.1 refuses every other send with EAGAIN until that channel completes it,
     * even after SHUT_RDWR, which blocks channel and session teardown. */
    LIBSSH2_CHANNEL *pending_send_channel;
    unsigned int pending_send_streamid;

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

static LIBSSH2_SEND_FUNC(ssh2_discard_send_cb) {
    (void) socket;
    (void) buffer;
    (void) flags;
    (void) abstract;
    return (ssize_t) length;
}

static LIBSSH2_RECV_FUNC(ssh2_eagain_recv_cb) {
    (void) socket;
    (void) buffer;
    (void) length;
    (void) flags;
    (void) abstract;
    return -EAGAIN;
}

// libssh2 keeps the state of an in-flight request or partial outbound packet on the session and cannot discard it.
// Shut the socket down (preserving socket->errCode) and, if a channel owns a buffered partial packet, clear it locally
// so libssh2 1.11.1's send_existing() stops returning EAGAIN during channel and session teardown.
// Replaying libssh2_channel_write_ex(channel, streamid, nullptr, 0) is safe only after SHUT_RDWR: the discard send
// callback consumes the buffered remainder without touching the network, and -EAGAIN on recv avoids reading the dead
// socket if a prior LIBSSH2_ERROR_SOCKET_SEND already reset channel->write_state to idle.
static inline void ssh2_abandon_session(LIBSSH2_SESSION *session) {
    auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
    auto socket = data->socket;
    const int err = socket->errCode;
    socket->shutdown(SHUT_RDWR);
    socket->set_err(err);

    LIBSSH2_CHANNEL *channel = data->pending_send_channel;
    if (!channel) {
        return;
    }
    const unsigned int streamid = data->pending_send_streamid;
    data->pending_send_channel = nullptr;
    data->pending_send_streamid = 0;

    const int blocking = libssh2_session_get_blocking(session);
    libssh2_session_set_blocking(session, 0);
    auto prev_send = libssh2_session_callback_set(session, LIBSSH2_CALLBACK_SEND, (void *) ssh2_discard_send_cb);
    auto prev_recv = libssh2_session_callback_set(session, LIBSSH2_CALLBACK_RECV, (void *) ssh2_eagain_recv_cb);
    (libssh2_channel_write_ex)(channel, streamid, nullptr, 0);
    libssh2_session_callback_set(session, LIBSSH2_CALLBACK_RECV, prev_recv);
    libssh2_session_callback_set(session, LIBSSH2_CALLBACK_SEND, prev_send);
    libssh2_session_set_blocking(session, blocking);
}

static inline void ssh2_channel_track_pending_send(LIBSSH2_SESSION *session,
                                                   LIBSSH2_CHANNEL *channel,
                                                   unsigned int streamid,
                                                   ssize_t rc) {
    auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
    if (rc == LIBSSH2_ERROR_EAGAIN) {
        if (!data->pending_send_channel &&
            (libssh2_session_block_directions(session) & LIBSSH2_SESSION_BLOCK_OUTBOUND)) {
            data->pending_send_channel = channel;
            data->pending_send_streamid = streamid;
        }
    } else if (data->pending_send_channel == channel) {
        if (rc < 0) {
            // Do not trust direction flags here: another channel's window-full wait can clear BLOCK_OUTBOUND
            // while session->packet.olen is still set, and send_existing() leaves olen non-zero on send errors.
            ssh2_abandon_session(session);
        } else {
            data->pending_send_channel = nullptr;
            data->pending_send_streamid = 0;
        }
    }
}

static inline void ssh2_sftp_track_pending_send_wait(php_ssh2_session_data *data,
                                                     LIBSSH2_SFTP *sftp,
                                                     swoole::EventType event) {
    if (!sftp) {
        return;
    }
    if (event == SW_EVENT_WRITE) {
        if (!data->pending_send_channel) {
            data->pending_send_channel = libssh2_sftp_get_channel(sftp);
            data->pending_send_streamid = 0;
        }
    } else if (data->pending_send_channel && data->pending_send_channel == libssh2_sftp_get_channel(sftp)) {
        // The outbound send finished and the SFTP call moved on to waiting for an inbound reply.
        data->pending_send_channel = nullptr;
        data->pending_send_streamid = 0;
    }
}

static inline void ssh2_sftp_finish_pending_send(LIBSSH2_SESSION *session,
                                                 php_ssh2_session_data *data,
                                                 LIBSSH2_SFTP *sftp,
                                                 int err) {
    if (!sftp || !data->pending_send_channel || !data->socket->is_connected()) {
        return;
    }
    if (data->pending_send_channel == libssh2_sftp_get_channel(sftp)) {
        if (err == LIBSSH2_ERROR_SOCKET_SEND) {
            ssh2_abandon_session(session);
        } else {
            data->pending_send_channel = nullptr;
            data->pending_send_streamid = 0;
        }
    }
}

static inline int ssh2_async_call(LIBSSH2_SESSION *session,
                                  const std::function<int(void)> &fn,
                                  double timeout = 0,
                                  bool *timeout_event = nullptr,
                                  php_ssh2_poll_state *poll_state = nullptr,
                                  bool abandon_on_failure = false,
                                  LIBSSH2_SFTP *sftp = nullptr) {
    auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
    auto socket = data->socket;

    if (timeout_event) {
        *timeout_event = false;
    }

    // An abandoned session has no usable connection left.
    if (!socket->is_connected()) {
        return LIBSSH2_ERROR_SOCKET_NONE;
    }

    socket->check_bound_co(SW_EVENT_READ);
    socket->check_bound_co(SW_EVENT_WRITE);

    int rc = 0;
    while (1) {
        rc = fn();
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            // A shut-down socket stays readable, which would spin on EAGAIN.
            if (!socket->is_connected()) {
                return LIBSSH2_ERROR_SOCKET_NONE;
            }
            const auto event = ssh2_get_event_type(session);
            ssh2_sftp_track_pending_send_wait(data, sftp, event);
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
                if (abandon_on_failure && socket->is_connected()) {
                    ssh2_abandon_session(session);
                }
                return LIBSSH2_ERROR_SOCKET_NONE;
            }
            continue;
        }
        ssh2_sftp_finish_pending_send(session, data, sftp, rc);
        break;
    }
    return rc;
}

template <typename T>
static inline T *ssh2_async_call_ex(LIBSSH2_SESSION *session,
                                    const std::function<T *(void)> &fn,
                                    bool abandon_on_failure = false,
                                    LIBSSH2_SFTP *sftp = nullptr) {
    auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
    auto socket = data->socket;

    if (!socket->is_connected()) {
        return nullptr;
    }

    socket->check_bound_co(SW_EVENT_READ);
    socket->check_bound_co(SW_EVENT_WRITE);

    T *handle;
    while (1) {
        handle = fn();
        if (handle) {
            ssh2_sftp_finish_pending_send(session, data, sftp, 0);
            return handle;
        }
        const int err = libssh2_session_last_errno(session);
        if (err == LIBSSH2_ERROR_EAGAIN && socket->is_connected()) {
            const auto event = ssh2_get_event_type(session);
            ssh2_sftp_track_pending_send_wait(data, sftp, event);
            if (socket->poll(event)) {
                // A retry can return NULL without setting an error, so clear the EAGAIN first as libssh2's own wait
                // does
                libssh2_session_set_last_error(session, LIBSSH2_ERROR_NONE, NULL);
                continue;
            }
            if (abandon_on_failure && socket->is_connected()) {
                ssh2_abandon_session(session);
            }
        } else {
            ssh2_sftp_finish_pending_send(session, data, sftp, err);
        }
        break;
    }
    return nullptr;
}

static inline int ssh2_release_call(LIBSSH2_SESSION *session,
                                    const std::function<int(void)> &fn,
                                    double timeout = 0,
                                    LIBSSH2_SFTP *sftp = nullptr) {
    auto socket = ssh2_get_socket(session);

    // A disconnected socket cannot be waited on, so run the call once and let libssh2 fail locally.
    if (socket->has_bound() || !socket->is_connected()) {
        return fn();
    }
    if (swoole_coroutine_is_in()) {
        return ssh2_async_call(session, fn, timeout, nullptr, nullptr, false, sftp);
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
    auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
    if (data->pending_send_channel == channel) {
        ssh2_abandon_session(session);
    }
    return ssh2_release_call(session, [&]() { return libssh2_channel_free(channel); }, timeout);
}

static inline void ssh2_sftp_handle_track(LIBSSH2_SESSION *session, LIBSSH2_SFTP_HANDLE *handle, LIBSSH2_SFTP *sftp) {
    auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
    if (!data->sftp_handles) {
        data->sftp_handles = new std::unordered_map<LIBSSH2_SFTP_HANDLE *, LIBSSH2_SFTP *>();
    }
    (*data->sftp_handles)[handle] = sftp;
}

/**
 * Close an SFTP handle. libssh2 frees the handle on every result except an unfinished request, so only that case
 * keeps it tracked for the later release. Returns the libssh2 result.
 */
static inline int ssh2_sftp_handle_close(LIBSSH2_SESSION *session,
                                         LIBSSH2_SFTP_HANDLE *handle,
                                         LIBSSH2_SFTP *sftp,
                                         bool release = false) {
    bool freed = false;
    const auto fn = [&]() {
        int rc = libssh2_sftp_close_handle(handle);
        freed = rc != LIBSSH2_ERROR_EAGAIN && rc != LIBSSH2_ERROR_TIMEOUT;
        return rc;
    };
    int rc = release ? ssh2_release_call(session, fn, 0, sftp)
                     : ssh2_async_call(session, fn, 0, nullptr, nullptr, true, sftp);
    if (release && (rc == LIBSSH2_ERROR_EAGAIN || rc == LIBSSH2_ERROR_TIMEOUT || rc == LIBSSH2_ERROR_SOCKET_SEND)) {
        auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
        if (data->socket->is_connected() && !data->pending_send_channel &&
            (libssh2_session_block_directions(session) & LIBSSH2_SESSION_BLOCK_OUTBOUND)) {
            data->pending_send_channel = libssh2_sftp_get_channel(sftp);
            data->pending_send_streamid = 0;
        }
    }
    if (freed) {
        auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
        if (data->sftp_handles) {
            data->sftp_handles->erase(handle);
        }
    }
    return rc;
}

/**
 * Release the handles that were never closed, or whose close did not finish, for one SFTP session or for all of them.
 */
static inline void ssh2_sftp_handles_release(LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp = nullptr) {
    auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
    if (!data->sftp_handles) {
        return;
    }

    std::vector<LIBSSH2_SFTP_HANDLE *> handles;
    for (const auto &item : *data->sftp_handles) {
        if (!sftp || item.second == sftp) {
            handles.push_back(item.first);
        }
    }
    for (auto handle : handles) {
        // A concurrent close may have released it while this loop yielded.
        auto it = data->sftp_handles->find(handle);
        if (it == data->sftp_handles->end()) {
            continue;
        }
        // An unresponsive peer would stall every remaining handle, so leave them to the local release after shutdown.
        if (ssh2_sftp_handle_close(session, handle, it->second, true) != 0 && data->sftp_handles->count(handle) &&
            data->socket->is_connected()) {
            break;
        }
    }
}

static inline int ssh2_release_sftp(LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp) {
    auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
    LIBSSH2_CHANNEL *channel = libssh2_sftp_get_channel(sftp);
    if (data->pending_send_channel && data->pending_send_channel == channel) {
        ssh2_abandon_session(session);
    }
    // libssh2_sftp_shutdown() does not free handles that are still open.
    ssh2_sftp_handles_release(session, sftp);
    if (data->pending_send_channel && data->pending_send_channel == channel) {
        ssh2_abandon_session(session);
        ssh2_sftp_handles_release(session, sftp);
    }
    return ssh2_release_call(session, [&]() { return libssh2_sftp_shutdown(sftp); });
}
