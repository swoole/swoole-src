#pragma once

#include "php_swoole_cxx.h"
#include "php_swoole_ssh2_def.h"

#include <deque>
#include <unordered_map>
#include <vector>

#include <libssh2.h>
#include <libssh2_sftp.h>
#include <libssh2_publickey.h>

#if LIBSSH2_VERSION_NUM < 0x010900
#error "Swoole SSH2 support requires libssh2 1.9.0 or newer"
#endif

struct php_ssh2_deferred_release {
    enum class Type : uint8_t {
        Channel,
        Sftp,
        SftpHandle,
        Listener,
        Pkey,
    };
    Type type;
    void *ptr;
    double timeout;
};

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

    /* Releases deferred while another channel owned pending_send_channel (or while the socket was busy/full). */
    std::deque<php_ssh2_deferred_release> *deferred_releases;
    bool draining_deferred_releases;

    /* Borrowed session resource registered in Zend's list, used to detect disconnect across yielding drains. */
    zend_resource *session_rsrc;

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

static inline php_ssh2_session_data *ssh2_session_data(LIBSSH2_SESSION *session) {
    return *(php_ssh2_session_data **) libssh2_session_abstract(session);
}

static inline SocketImpl *ssh2_get_socket(LIBSSH2_SESSION *session) {
    return ssh2_session_data(session)->socket;
}

static inline bool php_ssh2_session_is_open(zend_resource *session_rsrc) {
    return session_rsrc && session_rsrc->ptr != nullptr;
}

static inline zend_resource *ssh2_register_session_resource(LIBSSH2_SESSION *session, int le_session) {
    zend_resource *rsrc = zend_register_resource(session, le_session);
    ssh2_session_data(session)->session_rsrc = rsrc;
    return rsrc;
}

static inline bool ssh2_has_pending_send(LIBSSH2_SESSION *session) {
    return ssh2_session_data(session)->pending_send_channel != nullptr;
}

static inline bool ssh2_has_deferred_releases(const php_ssh2_session_data *data) {
    return data->deferred_releases && !data->deferred_releases->empty();
}

static inline bool ssh2_poll_writable(SocketImpl *socket, int timeout_ms) {
    struct pollfd pfd = {};
    pfd.fd = socket->get_fd();
    pfd.events = POLLOUT;
    int rc;
    do {
        rc = poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && sw_errno() == EINTR);
    return rc > 0 && (pfd.revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL)) != 0;
}

static inline long ssh2_release_timeout_ms(SocketImpl *socket, double timeout) {
    double release_timeout = timeout > 0 ? timeout : socket->get_timeout(SW_TIMEOUT_READ);
    if (release_timeout <= 0) {
        release_timeout = SW_SOCKET_DEFAULT_READ_TIMEOUT;
    }
    double timeout_ms_value = release_timeout * 1000;
    long timeout_ms = timeout_ms_value >= LONG_MAX ? LONG_MAX : static_cast<long>(timeout_ms_value);
    return timeout_ms == 0 ? 1 : timeout_ms;
}

static inline bool ssh2_wait_writable(SocketImpl *socket, double timeout, bool use_blocking) {
    if (ssh2_poll_writable(socket, 0)) {
        return true;
    }
    if (!use_blocking) {
        return socket->poll(SW_EVENT_WRITE, timeout);
    }
    long timeout_ms = ssh2_release_timeout_ms(socket, timeout);
    return ssh2_poll_writable(socket, timeout_ms >= INT_MAX ? INT_MAX : static_cast<int>(timeout_ms));
}

class ResourceGuard {
    zval zres_;

  public:
    ResourceGuard(zval *zres) {
        zval_addref_p(zres);
        zres_ = *zres;
    }
    explicit ResourceGuard(zend_resource *rsrc) {
        if (rsrc) {
            ZVAL_RES(&zres_, rsrc);
            GC_ADDREF(rsrc);
        } else {
            ZVAL_UNDEF(&zres_);
        }
    }
    ~ResourceGuard() {
        if (Z_TYPE(zres_) != IS_UNDEF) {
            zval_ptr_dtor(&zres_);
        }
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

static inline int ssh2_deferred_release_step(const php_ssh2_deferred_release &entry, bool &freed) {
    int rc = 0;
    switch (entry.type) {
    case php_ssh2_deferred_release::Type::Channel:
        rc = libssh2_channel_free(static_cast<LIBSSH2_CHANNEL *>(entry.ptr));
        break;
    case php_ssh2_deferred_release::Type::Sftp:
        rc = libssh2_sftp_shutdown(static_cast<LIBSSH2_SFTP *>(entry.ptr));
        break;
    case php_ssh2_deferred_release::Type::SftpHandle:
        break;
    case php_ssh2_deferred_release::Type::Listener:
        rc = (libssh2_channel_forward_cancel)(static_cast<LIBSSH2_LISTENER *>(entry.ptr));
        break;
    case php_ssh2_deferred_release::Type::Pkey:
        rc = libssh2_publickey_shutdown(static_cast<LIBSSH2_PUBLICKEY *>(entry.ptr));
        break;
    }
    freed = rc != LIBSSH2_ERROR_EAGAIN && rc != LIBSSH2_ERROR_TIMEOUT;
    return rc;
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

static inline bool ssh2_deferred_releases_drain(LIBSSH2_SESSION *session, bool in_dtor = false);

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
                                    LIBSSH2_SFTP *sftp = nullptr,
                                    bool drain_deferred = false) {
    auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
    if (drain_deferred && (data->pending_send_channel || ssh2_has_deferred_releases(data))) {
        zend_resource *session_rsrc = data->session_rsrc;
        ResourceGuard guard(session_rsrc);
        if (!ssh2_deferred_releases_drain(session)) {
            if (!session_rsrc || php_ssh2_session_is_open(session_rsrc)) {
                libssh2_session_set_last_error(session, LIBSSH2_ERROR_EAGAIN, "Would block");
            }
            return nullptr;
        }
        if (session_rsrc && !php_ssh2_session_is_open(session_rsrc)) {
            return nullptr;
        }
        data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
    }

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
                                    LIBSSH2_SFTP *sftp = nullptr,
                                    bool abandon_on_failure = false,
                                    bool in_dtor = false,
                                    bool *entered = nullptr) {
    auto mark_entered = [&]() {
        if (entered) {
            *entered = true;
        }
    };
    if (entered) {
        *entered = false;
    }

    auto data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
    auto socket = data->socket;

    // A disconnected or bound socket cannot be waited on, so run the call once and let libssh2 fail locally.
    if (socket->has_bound() || !socket->is_connected()) {
        mark_entered();
        return fn();
    }
    if (swoole_coroutine_is_in()) {
        zend_resource *session_rsrc = in_dtor ? nullptr : data->session_rsrc;
        // Check write readiness before entering libssh2 so a full send buffer does not leave a stack-allocated
        // EOF packet stuck in session->packet on timeout, cancellation, or concurrent disconnect.
        if (!ssh2_wait_writable(socket, timeout, false)) {
            return LIBSSH2_ERROR_EAGAIN;
        }
        if (session_rsrc && !php_ssh2_session_is_open(session_rsrc)) {
            return LIBSSH2_ERROR_SOCKET_NONE;
        }
        data = *(php_ssh2_session_data **) libssh2_session_abstract(session);
        socket = data->socket;
        if (!socket->is_connected()) {
            mark_entered();
            return fn();
        }
        if (data->pending_send_channel || socket->has_bound()) {
            return LIBSSH2_ERROR_EAGAIN;
        }
        mark_entered();
        return ssh2_async_call(session, fn, timeout, nullptr, nullptr, abandon_on_failure, sftp);
    }
    if (EG(flags) & EG_FLAGS_IN_SHUTDOWN) {
        mark_entered();
        return fn();
    }
    if (!ssh2_wait_writable(socket, timeout, true)) {
        return LIBSSH2_ERROR_EAGAIN;
    }

    int blocking = libssh2_session_get_blocking(session);
    long session_timeout = libssh2_session_get_timeout(session);
    libssh2_session_set_timeout(session, ssh2_release_timeout_ms(socket, timeout));
    libssh2_session_set_blocking(session, 1);
    mark_entered();
    int rc = fn();
    libssh2_session_set_blocking(session, blocking);
    libssh2_session_set_timeout(session, session_timeout);

    if (abandon_on_failure && socket->is_connected() &&
        (rc == LIBSSH2_ERROR_TIMEOUT || rc == LIBSSH2_ERROR_SOCKET_SEND)) {
        if (sftp && !data->pending_send_channel &&
            (libssh2_session_block_directions(session) & LIBSSH2_SESSION_BLOCK_OUTBOUND)) {
            data->pending_send_channel = libssh2_sftp_get_channel(sftp);
            data->pending_send_streamid = 0;
        }
        ssh2_abandon_session(session);
    }
    return rc;
}

static inline void ssh2_defer_release(php_ssh2_session_data *data,
                                      php_ssh2_deferred_release::Type type,
                                      void *ptr,
                                      double timeout = 0) {
    if (!data->deferred_releases) {
        data->deferred_releases = new std::deque<php_ssh2_deferred_release>();
    }
    data->deferred_releases->push_back({type, ptr, timeout});
}

static inline void ssh2_sftp_handle_track(LIBSSH2_SESSION *session, LIBSSH2_SFTP_HANDLE *handle, LIBSSH2_SFTP *sftp) {
    auto data = ssh2_session_data(session);
    if (!data->sftp_handles) {
        data->sftp_handles = new std::unordered_map<LIBSSH2_SFTP_HANDLE *, LIBSSH2_SFTP *>();
    }
    (*data->sftp_handles)[handle] = sftp;
}

static inline bool ssh2_sftp_has_handles(php_ssh2_session_data *data, LIBSSH2_SFTP *sftp) {
    if (!data->sftp_handles) {
        return false;
    }
    for (const auto &item : *data->sftp_handles) {
        if (item.second == sftp) {
            return true;
        }
    }
    return false;
}

/**
 * Close an SFTP handle. libssh2 frees the handle on every result except an unfinished request, so only that case
 * keeps it tracked for the later release. Non-release closes defer without abandoning while another send is pending
 * or another coroutine/drain owns the connected socket.
 */
static inline int ssh2_sftp_handle_close(LIBSSH2_SESSION *session,
                                         LIBSSH2_SFTP_HANDLE *handle,
                                         LIBSSH2_SFTP *sftp,
                                         bool release = false,
                                         bool in_dtor = false,
                                         bool *entered = nullptr) {
    if (entered) {
        *entered = false;
    }

    auto data = ssh2_session_data(session);
    if (ssh2_has_pending_send(session) ||
        (!release &&
         (data->draining_deferred_releases || (data->socket->is_connected() && data->socket->has_bound())))) {
        if (!release) {
            ssh2_defer_release(data, php_ssh2_deferred_release::Type::SftpHandle, handle);
        }
        return LIBSSH2_ERROR_EAGAIN;
    }

    zend_resource *session_rsrc = in_dtor ? nullptr : data->session_rsrc;
    ResourceGuard guard(session_rsrc);

    bool freed = false;
    const auto fn = [&]() {
        int rc = libssh2_sftp_close_handle(handle);
        freed = rc != LIBSSH2_ERROR_EAGAIN && rc != LIBSSH2_ERROR_TIMEOUT;
        if (freed) {
            auto current = ssh2_session_data(session);
            if (current->sftp_handles) {
                current->sftp_handles->erase(handle);
            }
        }
        return rc;
    };
    bool call_entered = !release;
    int rc = release ? ssh2_release_call(session, fn, 0, sftp, !in_dtor, in_dtor, &call_entered)
                     : ssh2_async_call(session, fn, 0, nullptr, nullptr, true, sftp);
    if (entered) {
        *entered = call_entered;
    }
    if (session_rsrc && !php_ssh2_session_is_open(session_rsrc)) {
        return rc;
    }
    data = ssh2_session_data(session);
    if (!freed && release && !in_dtor && !data->socket->is_connected()) {
        rc = fn();
    }
    if (!freed && !release) {
        ssh2_defer_release(data, php_ssh2_deferred_release::Type::SftpHandle, handle);
    }
    return rc;
}

/**
 * Release tracked SFTP handles (all handles or those for one SFTP subsystem).
 * Returns false if the session closed while yielding.
 */
static inline bool ssh2_sftp_handles_release(LIBSSH2_SESSION *session,
                                             LIBSSH2_SFTP *sftp = nullptr,
                                             bool in_dtor = false,
                                             bool *precheck_failed = nullptr) {
    auto data = ssh2_session_data(session);
    if (!data->sftp_handles) {
        return true;
    }

    zend_resource *session_rsrc = in_dtor ? nullptr : data->session_rsrc;

    std::vector<LIBSSH2_SFTP_HANDLE *> handles;
    for (const auto &item : *data->sftp_handles) {
        if (!sftp || item.second == sftp) {
            handles.push_back(item.first);
        }
    }
    for (auto handle : handles) {
        if (session_rsrc && !php_ssh2_session_is_open(session_rsrc)) {
            return false;
        }
        data = ssh2_session_data(session);
        // A concurrent close may have released it while this loop yielded.
        auto it = data->sftp_handles->find(handle);
        if (it == data->sftp_handles->end()) {
            continue;
        }
        if (ssh2_has_pending_send(session)) {
            break;
        }
        bool entered = false;
        int rc = ssh2_sftp_handle_close(session, handle, it->second, true, in_dtor, &entered);
        if (session_rsrc && !php_ssh2_session_is_open(session_rsrc)) {
            return false;
        }
        if (!entered) {
            if (precheck_failed) {
                *precheck_failed = true;
            }
            break;
        }
        data = ssh2_session_data(session);
        // An unresponsive peer would stall every remaining handle, so leave them to the local release after shutdown.
        if (rc != 0 && data->sftp_handles->count(handle) && data->socket->is_connected()) {
            break;
        }
    }
    return true;
}

/**
 * Drain deferred releases once no outbound packet is pending.
 * Returns false if the session closed, an outbound packet remains pending, or a write-readiness precheck failed.
 */
static inline bool ssh2_deferred_releases_drain(LIBSSH2_SESSION *session, bool in_dtor) {
    auto data = ssh2_session_data(session);
    if (data->pending_send_channel) {
        return false;
    }
    if (!ssh2_has_deferred_releases(data)) {
        return true;
    }
    if (!in_dtor && (data->draining_deferred_releases || (data->socket->is_connected() && data->socket->has_bound()))) {
        return true;
    }

    zend_resource *session_rsrc = in_dtor ? nullptr : data->session_rsrc;
    ResourceGuard guard(session_rsrc);

    auto finish = [&](bool ok) {
        if (!session_rsrc || php_ssh2_session_is_open(session_rsrc)) {
            auto current = ssh2_session_data(session);
            current->draining_deferred_releases = false;
            return ok && !current->pending_send_channel;
        }
        return false;
    };

    data->draining_deferred_releases = true;

    while (data->deferred_releases && !data->deferred_releases->empty()) {
        if (data->pending_send_channel || (!in_dtor && data->socket->is_connected() && data->socket->has_bound())) {
            break;
        }

        // Keep the active entry at the front across polls so concurrent session teardown always sees and frees it.
        const auto entry = data->deferred_releases->front();
        if (entry.type == php_ssh2_deferred_release::Type::SftpHandle) {
            auto *handle = static_cast<LIBSSH2_SFTP_HANDLE *>(entry.ptr);
            if (!data->sftp_handles) {
                data->deferred_releases->pop_front();
                continue;
            }
            auto it = data->sftp_handles->find(handle);
            if (it == data->sftp_handles->end()) {
                data->deferred_releases->pop_front();
                continue;
            }
            bool entered = false;
            ssh2_sftp_handle_close(session, handle, it->second, true, in_dtor, &entered);
            if (session_rsrc && !php_ssh2_session_is_open(session_rsrc)) {
                return finish(false);
            }
            data = ssh2_session_data(session);
            if (!data->sftp_handles || !data->sftp_handles->count(handle)) {
                data->deferred_releases->pop_front();
                continue;
            }
            if (!entered || (!in_dtor && data->socket->errCode == ECANCELED)) {
                return finish(false);
            }
            break;
        }

        if (entry.type == php_ssh2_deferred_release::Type::Sftp) {
            auto *sftp = static_cast<LIBSSH2_SFTP *>(entry.ptr);
            bool precheck_failed = false;
            if (!ssh2_sftp_handles_release(session, sftp, in_dtor, &precheck_failed) || precheck_failed) {
                return finish(false);
            }
            data = ssh2_session_data(session);
            if (ssh2_sftp_has_handles(data, sftp) || data->pending_send_channel) {
                break;
            }
        }

        bool freed = false;
        bool entered = false;
        auto fn = [&]() {
            int rc = ssh2_deferred_release_step(entry, freed);
            if (freed) {
                ssh2_session_data(session)->deferred_releases->pop_front();
            }
            return rc;
        };
        ssh2_release_call(session, fn, entry.timeout, nullptr, false, in_dtor, &entered);

        if (session_rsrc && !php_ssh2_session_is_open(session_rsrc)) {
            return finish(false);
        }
        data = ssh2_session_data(session);
        if (!freed && !in_dtor && !data->socket->is_connected()) {
            fn();
        }
        if (!freed) {
            if (data->pending_send_channel || !entered || (!in_dtor && data->socket->errCode == ECANCELED)) {
                return finish(false);
            }
            if (data->socket->is_connected() &&
                (libssh2_session_block_directions(session) & LIBSSH2_SESSION_BLOCK_OUTBOUND)) {
                if (!in_dtor) {
                    ssh2_abandon_session(session);
                    fn();
                }
                return finish(false);
            }
            break;
        }
    }

    return finish(true);
}

static inline int ssh2_release_resource(LIBSSH2_SESSION *session,
                                        php_ssh2_deferred_release::Type type,
                                        void *ptr,
                                        double timeout = 0) {
    auto data = ssh2_session_data(session);
    LIBSSH2_CHANNEL *owner = nullptr;
    if (type == php_ssh2_deferred_release::Type::Channel) {
        owner = static_cast<LIBSSH2_CHANNEL *>(ptr);
    } else if (type == php_ssh2_deferred_release::Type::Sftp) {
        owner = libssh2_sftp_get_channel(static_cast<LIBSSH2_SFTP *>(ptr));
    }

    if (data->draining_deferred_releases || (data->pending_send_channel && data->pending_send_channel != owner) ||
        (!data->pending_send_channel && data->socket->is_connected() && data->socket->has_bound())) {
        ssh2_defer_release(data, type, ptr, timeout);
        return 0;
    }
    if (owner && data->pending_send_channel == owner) {
        ssh2_abandon_session(session);
    }

    zend_resource *session_rsrc = data->session_rsrc;
    ResourceGuard guard(session_rsrc);

    if (type == php_ssh2_deferred_release::Type::Sftp) {
        auto *sftp = static_cast<LIBSSH2_SFTP *>(ptr);
        // libssh2_sftp_shutdown() does not free handles that are still open.
        if (!ssh2_sftp_handles_release(session, sftp)) {
            return LIBSSH2_ERROR_SOCKET_NONE;
        }
        data = ssh2_session_data(session);
        if (ssh2_sftp_has_handles(data, sftp) || data->pending_send_channel) {
            ssh2_defer_release(data, type, ptr, timeout);
            return 0;
        }
    }

    const php_ssh2_deferred_release entry{type, ptr, timeout};
    bool freed = false;
    bool entered = false;
    auto fn = [&]() { return ssh2_deferred_release_step(entry, freed); };
    int rc = ssh2_release_call(session, fn, timeout, nullptr, false, false, &entered);
    if (!session_rsrc || php_ssh2_session_is_open(session_rsrc)) {
        data = ssh2_session_data(session);
        if (!freed) {
            if (!data->socket->is_connected()) {
                rc = fn();
            } else if (data->pending_send_channel || !entered ||
                       !(libssh2_session_block_directions(session) & LIBSSH2_SESSION_BLOCK_OUTBOUND)) {
                ssh2_defer_release(data, type, ptr, timeout);
            } else {
                ssh2_abandon_session(session);
                rc = fn();
            }
        }
        if (freed || !data->socket->is_connected()) {
            ssh2_deferred_releases_drain(session);
        }
    }
    return rc;
}

static inline int ssh2_release_channel(LIBSSH2_SESSION *session, LIBSSH2_CHANNEL *channel, double timeout = 0) {
    return ssh2_release_resource(session, php_ssh2_deferred_release::Type::Channel, channel, timeout);
}

static inline int ssh2_release_sftp(LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp) {
    return ssh2_release_resource(session, php_ssh2_deferred_release::Type::Sftp, sftp);
}

static inline int ssh2_release_listener(LIBSSH2_SESSION *session, LIBSSH2_LISTENER *listener) {
    return ssh2_release_resource(session, php_ssh2_deferred_release::Type::Listener, listener);
}

static inline int ssh2_release_pkey(LIBSSH2_SESSION *session, LIBSSH2_PUBLICKEY *pkey) {
    return ssh2_release_resource(session, php_ssh2_deferred_release::Type::Pkey, pkey);
}
