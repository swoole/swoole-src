/*
   +----------------------------------------------------------------------+
   | PHP Version 7                                                        |
   +----------------------------------------------------------------------+
   | Copyright (c) 1997-2016 The PHP Group                                |
   +----------------------------------------------------------------------+
   | This source file is subject to version 3.01 of the PHP license,      |
   | that is bundled with this package in the file LICENSE, and is        |
   | available through the world-wide-web at the following url:           |
   | http://www.php.net/license/3_01.txt                                  |
   | If you did not receive a copy of the PHP license and are unable to   |
   | obtain it through the world-wide-web, please send a note to          |
   | license@php.net so we can mail you a copy immediately.               |
   +----------------------------------------------------------------------+
   | Author: Sara Golemon <pollita@php.net>                               |
   +----------------------------------------------------------------------+
*/

#include "php_ssh2.h"
#include "php_swoole_ssh2_hook.h"

#include <cmath>

void *php_ssh2_zval_from_resource_handle(int handle) {
    zval *val;
    zend_resource *zr;
    ZEND_HASH_FOREACH_VAL(&EG(regular_list), val) {
        zr = Z_RES_P(val);
        if (zr->handle == handle) {
            return val;
        }
    }
    ZEND_HASH_FOREACH_END();
    return NULL;
}

/* **********************
 * channel_stream_ops *
 ********************** */

/* Raw single-attempt libssh2 calls. Parenthesizing the name bypasses the
 * coroutine-hook function-like macros in php_swoole_ssh2_hook.h, so these surface
 * LIBSSH2_ERROR_EAGAIN to the caller instead of polling/yielding until data. */
static inline ssize_t php_ssh2_channel_read_raw(LIBSSH2_CHANNEL *channel, int streamid, char *buf, size_t count) {
    return (libssh2_channel_read_ex)(channel, streamid, buf, count);
}

static inline ssize_t php_ssh2_channel_write_raw(LIBSSH2_CHANNEL *channel,
                                                 int streamid,
                                                 const char *buf,
                                                 size_t count) {
    return (libssh2_channel_write_ex)(channel, streamid, buf, count);
}

static inline int php_ssh2_channel_eof_raw(LIBSSH2_CHANNEL *channel) {
    return (libssh2_channel_eof)(channel);
}

enum php_ssh2_channel_completion_state {
    PHP_SSH2_CHANNEL_COMPLETION_COMPLETE,
    PHP_SSH2_CHANNEL_COMPLETION_INCOMPLETE,
    PHP_SSH2_CHANNEL_COMPLETION_ERROR,
};

// Guard raw libssh2 calls that may invoke PHP callbacks so fclose() cannot free php_stream under
// active streams.c frames. Keep it clear while polling so another coroutine can close the stream.
struct StreamNoFcloseGuard {
    php_stream *stream;
    uint32_t had_flag;

    explicit StreamNoFcloseGuard(php_stream *s) : stream(s), had_flag(s->flags & PHP_STREAM_FLAG_NO_FCLOSE) {
        stream->flags |= PHP_STREAM_FLAG_NO_FCLOSE;
    }

    ~StreamNoFcloseGuard() {
        if (!had_flag) {
            stream->flags &= ~PHP_STREAM_FLAG_NO_FCLOSE;
        }
    }
};

static void php_ssh2_channel_release(php_ssh2_channel_data *abstract) {
    if (!abstract->state || (--abstract->state->refcount == 0)) {
        /* Last one out, turn off the lights */
        if (abstract->state) {
            if (abstract->state->pending_write) {
                zend_string_release(abstract->state->pending_write);
            }
            efree(abstract->state);
        }
        if (php_ssh2_session_is_open(abstract->session_rsrc)) {
            auto session = ssh2_get_session(abstract);
#ifdef PHP_SSH2_SESSION_TIMEOUT
            const double timeout = abstract->timeout / 1000.0;
#else
            const double timeout = 0;
#endif
            ssh2_release_channel(session, abstract->channel, timeout);
        }

        zend_list_delete(abstract->session_rsrc);
    }
    efree(abstract);
}

// Keep the wait local to this stream. A fetched sibling shares the channel but owns its own poll.
template <typename Call>
static int php_ssh2_channel_call(php_stream *stream, php_ssh2_channel_data *data, Call call) {
#ifdef PHP_SSH2_SESSION_TIMEOUT
    const double timeout = data->timeout / 1000.0;
#else
    const double timeout = 0;
#endif
    const int rc = ssh2_async_call(
        ssh2_get_session(data),
        [&]() {
            StreamNoFcloseGuard no_fclose(stream);
            return call();
        },
        timeout,
        &data->timeout_event,
        &data->poll);
    if (data->poll.release_on_return) {
        php_ssh2_channel_release(data);
    }
    return rc;
}

static php_ssh2_channel_completion_state php_ssh2_channel_complete(php_stream *stream,
                                                                   php_ssh2_channel_data *abstract,
                                                                   bool may_block) {
    if (abstract->poll.closing) {
        return PHP_SSH2_CHANNEL_COMPLETION_ERROR;
    }
    if (!abstract->wait_for_remote_close) {
        return PHP_SSH2_CHANNEL_COMPLETION_COMPLETE;
    }

    int state;
    if (may_block) {
        state =
            php_ssh2_channel_call(stream, abstract, [&]() { return libssh2_channel_wait_closed(abstract->channel); });
    } else {
        StreamNoFcloseGuard no_fclose(stream);
        state = libssh2_channel_wait_closed(abstract->channel);
    }

    if (state == 0) {
        return PHP_SSH2_CHANNEL_COMPLETION_COMPLETE;
    }
    if (state == LIBSSH2_ERROR_EAGAIN) {
        return PHP_SSH2_CHANNEL_COMPLETION_INCOMPLETE;
    }
    return PHP_SSH2_CHANNEL_COMPLETION_ERROR;
}

static php_ssh2_channel_state *php_ssh2_channel_ensure_state(php_ssh2_channel_data *data) {
    if (!data->state) {
        data->state = (php_ssh2_channel_state *) emalloc(sizeof(php_ssh2_channel_state));
        data->state->pending_write = NULL;
        data->state->pending_write_streamid = 0;
        data->state->refcount = 1;
    }
    return data->state;
}

static void php_ssh2_channel_track_write(php_ssh2_channel_data *abstract,
                                         ssize_t writestate,
                                         const char *buf,
                                         size_t length) {
    if (writestate == LIBSSH2_ERROR_EAGAIN) {
        php_ssh2_channel_state *state = php_ssh2_channel_ensure_state(abstract);
        if (!state->pending_write) {
            state->pending_write = zend_string_init(buf, length, 0);
            state->pending_write_streamid = abstract->streamid;
        }
    } else if (abstract->state && abstract->state->pending_write) {
        zend_string_release(abstract->state->pending_write);
        abstract->state->pending_write = NULL;
    }
}

static ssize_t php_ssh2_channel_stream_write(php_stream *stream, const char *buf, size_t count) {
    php_ssh2_channel_data *abstract = (php_ssh2_channel_data *) stream->abstract;
    ssize_t writestate;

    if (abstract->poll.closing) {
        return -1;
    }

    abstract->timeout_event = false;

    if (!php_ssh2_session_is_open(abstract->session_rsrc)) {
        return -1;
    }

    auto session = ssh2_get_session(abstract);

    // PHP's close-time filter flush can write buffered filter output before ops->close runs.
    // Fail that write while another coroutine owns the session socket so fclose can proceed
    // without hitting check_bound_co() or claiming discarded bytes were sent.
    if (stream->in_free && ssh2_get_socket(session)->has_bound()) {
        abstract->close_write_skipped = true;
        return -1;
    }

    // libssh2 sends at most 32700 bytes per call, so this bounds the bytes kept for a retry
    size_t length = MIN(count, 32768);
    // After EAGAIN, libssh2 finishes the earlier write and reports its length whatever buffer or stream ID it is
    // given next, so a shorter buffer would be over-read and different bytes or another stream ID would be
    // reported as written
    if (abstract->state && abstract->state->pending_write) {
        zend_string *pending = abstract->state->pending_write;
        if (abstract->streamid != abstract->state->pending_write_streamid || count < ZSTR_LEN(pending) ||
            memcmp(buf, ZSTR_VAL(pending), ZSTR_LEN(pending)) != 0) {
            return -1;
        }
        length = ZSTR_LEN(pending);
    }

    if (!abstract->is_blocking) {
        StreamNoFcloseGuard no_fclose(stream);
        writestate = php_ssh2_channel_write_raw(abstract->channel, abstract->streamid, buf, length);
        php_ssh2_channel_track_write(abstract, writestate, buf, length);
        if (writestate == LIBSSH2_ERROR_EAGAIN) {
            return 0;
        }
        return writestate;
    }

    writestate = php_ssh2_channel_call(stream, abstract, [&]() {
        ssize_t rc = php_ssh2_channel_write_raw(abstract->channel, abstract->streamid, buf, length);
        php_ssh2_channel_track_write(abstract, rc, buf, length);
        return rc;
    });

    return writestate;
}

static ssize_t php_ssh2_channel_stream_read(php_stream *stream, char *buf, size_t count) {
    php_ssh2_channel_data *abstract = (php_ssh2_channel_data *) stream->abstract;
    ssize_t readstate;

    if (abstract->poll.closing) {
        return -1;
    }

    abstract->timeout_event = false;

    if (!php_ssh2_session_is_open(abstract->session_rsrc)) {
        stream->eof = 1;
        return -1;
    }

    if (!abstract->is_blocking) {
        {
            StreamNoFcloseGuard no_fclose(stream);
            readstate = php_ssh2_channel_read_raw(abstract->channel, abstract->streamid, buf, count);
        }
        if (readstate == LIBSSH2_ERROR_EAGAIN) {
            stream->eof = 0;
            return 0;
        }
        if (readstate == 0) {
            auto completion = php_ssh2_channel_complete(stream, abstract, false);
            if (completion == PHP_SSH2_CHANNEL_COMPLETION_ERROR) {
                /* Reads report the error; liveness publishes the terminal state. */
                return -1;
            }
            stream->eof = completion == PHP_SSH2_CHANNEL_COMPLETION_COMPLETE;
            return 0;
        }
        return readstate;
    }

    readstate = php_ssh2_channel_call(stream, abstract, [&]() {
        return php_ssh2_channel_read_raw(abstract->channel, abstract->streamid, buf, count);
    });

    if (readstate == 0) {
        auto completion = php_ssh2_channel_complete(stream, abstract, true);
        if (completion == PHP_SSH2_CHANNEL_COMPLETION_ERROR) {
            /* A completion timeout is retryable and must not be published as EOF. */
            return -1;
        }
        stream->eof = completion == PHP_SSH2_CHANNEL_COMPLETION_COMPLETE;
    }

    return readstate;
}

static int php_ssh2_channel_stream_close(php_stream *stream, int close_handle) {
    auto *data = static_cast<php_ssh2_channel_data *>(stream->abstract);
    auto &poll = data->poll;
    poll.closing = true;
    if (poll.owns_wait()) {
        poll.socket->cancel(poll.event);
    }
    // Cancellation may resume the caller synchronously and even destroy the session socket.
    int error = SW_ERROR_CO_CANNOT_CANCEL;
    if (poll.owns_wait() && !poll.socket->wait_for_pending_io()) {
        error = poll.socket->errCode;
    }
    if (poll.co) {
        // PHP frees the stream even if close fails. The suspended operation still owns the channel.
        poll.release_on_return = true;
        php_error_docref(NULL, E_WARNING, "Unable to finish pending SSH2 channel I/O during close (error %d)", error);
        return -1;
    }

    const bool close_write_skipped = data->close_write_skipped;
    php_ssh2_channel_release(data);

    // Warn after releasing the channel, so a throwing error handler cannot skip cleanup.
    if (close_write_skipped) {
        php_error_docref(NULL, E_WARNING, "Unable to write buffered channel output while the session socket is busy");
        return -1;
    }

    return 0;
}

static int php_ssh2_channel_stream_flush(php_stream *stream) {
    php_ssh2_channel_data *abstract = (php_ssh2_channel_data *) stream->abstract;

    if (!php_ssh2_session_is_open(abstract->session_rsrc)) {
        return -1;
    }

    // libssh2_channel_flush_ex() discards queued data and may send a window adjustment mid-write.
    // Skip the implicit flush on close, but report failure to explicit fflush() callers.
    if (abstract->state && abstract->state->pending_write) {
        return stream->in_free ? 0 : -1;
    }

    auto session = ssh2_get_session(abstract);

    // PHP flushes a written stream before closing it; skip that read-buffer discard when any
    // coroutine owns the session socket so close can either cancel this stream or leave others alone.
    if (stream->in_free && ssh2_get_socket(session)->has_bound()) {
        return 0;
    }

    return libssh2_channel_flush_ex(abstract->channel, abstract->streamid);
}

static int php_ssh2_channel_stream_cast(php_stream *stream, int castas, void **ret) {
    php_ssh2_channel_data *abstract = (php_ssh2_channel_data *) stream->abstract;
    LIBSSH2_SESSION *session;
    php_ssh2_session_data **session_data;

    if (!php_ssh2_session_is_open(abstract->session_rsrc)) {
        return FAILURE;
    }

    session =
        (LIBSSH2_SESSION *) zend_fetch_resource(abstract->session_rsrc, PHP_SSH2_SESSION_RES_NAME, le_ssh2_session);
    session_data = (php_ssh2_session_data **) libssh2_session_abstract(session);

    switch (castas) {
    case PHP_STREAM_AS_FD:
    case PHP_STREAM_AS_FD_FOR_SELECT:
    case PHP_STREAM_AS_SOCKETD:
        if (ret) {
            *(php_socket_t *) ret = (*session_data)->socket->get_fd();
        }
        return SUCCESS;
    default:
        return FAILURE;
    }
}

static int php_ssh2_channel_stream_set_option(php_stream *stream, int option, int value, void *ptrparam) {
    php_ssh2_channel_data *abstract = (php_ssh2_channel_data *) stream->abstract;
    int ret;

    switch (option) {
    case PHP_STREAM_OPTION_BLOCKING: {
        ret = abstract->is_blocking;
        abstract->is_blocking = value;
        return ret;
    }
    case PHP_STREAM_OPTION_META_DATA_API: {
        add_assoc_bool((zval *) ptrparam, "timed_out", abstract->timeout_event);
        add_assoc_bool((zval *) ptrparam, "blocked", abstract->is_blocking);
        add_assoc_bool((zval *) ptrparam, "eof", stream->eof);

        if (php_ssh2_session_is_open(abstract->session_rsrc)) {
            auto session = ssh2_get_session(abstract);
            char *exit_signal = NULL;
            size_t exit_signal_len = 0;

            /* A signalled command may have no exit-status, leaving libssh2's status at 0. */
            add_assoc_long((zval *) ptrparam, "exit_status", libssh2_channel_get_exit_status(abstract->channel));
            if (libssh2_channel_get_exit_signal(
                    abstract->channel, &exit_signal, &exit_signal_len, NULL, NULL, NULL, NULL) == 0 &&
                exit_signal) {
                add_assoc_stringl((zval *) ptrparam, "exit_signal", exit_signal, exit_signal_len);
                libssh2_free(session, exit_signal);
            } else {
                add_assoc_null((zval *) ptrparam, "exit_signal");
            }
        }

        return PHP_STREAM_OPTION_RETURN_OK;
    }
    case PHP_STREAM_OPTION_READ_TIMEOUT: {
#ifdef PHP_SSH2_SESSION_TIMEOUT
        struct timeval tv = *(struct timeval *) ptrparam;
        abstract->timeout = tv.tv_sec * 1000 + (tv.tv_usec / 1000);
        abstract->timeout_event = false;
        return PHP_STREAM_OPTION_RETURN_OK;
#else
        php_error_docref(NULL, E_WARNING, "No support for ssh2 stream timeout. Please recompile with libssh2 >= 1.2.9");
        return PHP_STREAM_OPTION_RETURN_ERR;
#endif
    }
    case PHP_STREAM_OPTION_CHECK_LIVENESS: {
        if (!php_ssh2_session_is_open(abstract->session_rsrc)) {
            stream->eof = 1;
            return PHP_STREAM_OPTION_RETURN_ERR;
        }

        stream->eof = php_ssh2_channel_eof_raw(abstract->channel) &&
                      php_ssh2_channel_complete(stream, abstract, false) != PHP_SSH2_CHANNEL_COMPLETION_INCOMPLETE;
        /* This check never blocks, so a completion error means the stream is dead. */
        return stream->eof ? PHP_STREAM_OPTION_RETURN_ERR : PHP_STREAM_OPTION_RETURN_OK;
    }
    }

    return PHP_STREAM_OPTION_RETURN_NOTIMPL;
}

php_stream_ops php_ssh2_channel_stream_ops = {
    php_ssh2_channel_stream_write,
    php_ssh2_channel_stream_read,
    php_ssh2_channel_stream_close,
    php_ssh2_channel_stream_flush,
    PHP_SSH2_CHANNEL_STREAM_NAME,
    NULL, /* seek */
    php_ssh2_channel_stream_cast,
    NULL, /* stat */
    php_ssh2_channel_stream_set_option,
};

/* *********************
 * Magic Path Helper *
 ********************* */

/* {{{ php_ssh2_parse_url
 * Parse an ssh2.*:// URL, accepting a "Resource id #N" host
 */
php_url *php_ssh2_parse_url(const char *path) {
    php_url *resource;
    const char *h;
    const char *path_in_original = strstr(path, "://");
    path_in_original = path_in_original ? strchr(path_in_original + 3, '/') : nullptr;

    h = strstr(path, "Resource id #");
    if (h && (!path_in_original || h < path_in_original)) {
        /* Starting with 5.6.28, 7.0.13 need to be clean, else php_url_parse will fail */
        char *tmp = estrdup(path);

        // The regions overlap, so strcpy() is not allowed here
        const char *rest = h + sizeof("Resource id #") - 1;
        memmove(tmp + (h - path), rest, strlen(rest) + 1);
        resource = php_url_parse(tmp);
        efree(tmp);
    } else {
        resource = php_url_parse(path);
    }
    if (!resource || !resource->path) {
        if (resource) {
            php_url_free(resource);
        }
        return NULL;
    }

    /*
     * php_url_parse() strips ?query and #fragment from resource->path, but both can be part of a file name.
     * Copy the path from the original string instead, starting at the first '/' after the authority, which
     * can itself contain '#' ("Resource id #N").
     */
    if (path_in_original && strpbrk(path_in_original, "#?")) {
        zend_string_release(resource->path);
        resource->path = zend_string_init(path_in_original, strlen(path_in_original), 0);
    }

    return resource;
}
/* }}} */

/* {{{ php_ssh2_fopen_wraper_parse_path
 * Parse an ssh2.*:// path
 */
php_url *php_ssh2_fopen_wraper_parse_path(const char *path,
                                          const char *type,
                                          php_stream_context *context,
                                          LIBSSH2_SESSION **psession,
                                          zend_resource **presource,
                                          LIBSSH2_SFTP **psftp,
                                          zend_resource **psftp_rsrc) {
    php_ssh2_sftp_data *sftp_data = NULL;
    LIBSSH2_SESSION *session;
    php_url *resource;
    zval *methods = NULL, *callbacks = NULL, zsession, *tmpzval;
    zend_long resource_id;
    char *username = NULL, *password = NULL, *pubkey_file = NULL, *privkey_file = NULL;
    int username_len = 0, password_len = 0;

    resource = php_ssh2_parse_url(path);
    if (!resource) {
        return NULL;
    }

    if (strncmp(ZSTR_VAL(resource->scheme), "ssh2.", sizeof("ssh2.") - 1)) {
        /* Not an ssh wrapper */
        php_url_free(resource);
        return NULL;
    }

    if (strcmp(ZSTR_VAL(resource->scheme) + sizeof("ssh2.") - 1, type)) {
        /* Wrong ssh2. wrapper type */
        php_url_free(resource);
        return NULL;
    }

    if (!resource->host) {
        php_url_free(resource);
        return NULL;
    }

    /* Look for a resource ID to reuse a session */
    if (is_numeric_string(ZSTR_VAL(resource->host), ZSTR_LEN(resource->host), &resource_id, NULL, 0) == IS_LONG) {
        php_ssh2_sftp_data *sftp_data;
        zval *zresource;

        if ((zresource = (zval *) php_ssh2_zval_from_resource_handle(resource_id)) == NULL) {
            php_url_free(resource);
            return NULL;
        }

        if (psftp) {
            /* suppress potential warning by passing NULL as resource_type_name */
            sftp_data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zresource), NULL, le_ssh2_sftp);
            if (sftp_data) {
                if (!php_ssh2_session_is_open(sftp_data->session_rsrc)) {
                    php_url_free(resource);
                    return NULL;
                }

                /* Want the sftp layer */
                Z_ADDREF_P(zresource);
                *psftp_rsrc = Z_RES_P(zresource);
                *psftp = sftp_data->sftp;
                *presource = sftp_data->session_rsrc;
                *psession = sftp_data->session;
                return resource;
            }
        }
        session =
            (LIBSSH2_SESSION *) zend_fetch_resource(Z_RES_P(zresource), PHP_SSH2_SESSION_RES_NAME, le_ssh2_session);
        if (session) {
            if (psftp) {
                /* We need an sftp layer too */
                LIBSSH2_SFTP *sftp = libssh2_sftp_init(session);

                if (!sftp) {
                    php_url_free(resource);
                    return NULL;
                }
                sftp_data = (php_ssh2_sftp_data *) emalloc(sizeof(php_ssh2_sftp_data));
                sftp_data->sftp = sftp;
                sftp_data->session = session;
                sftp_data->session_rsrc = Z_RES_P(zresource);
                Z_ADDREF_P(zresource);
                *psftp_rsrc = zend_register_resource(sftp_data, le_ssh2_sftp);
                *psftp = sftp;
                *presource = Z_RES_P(zresource);
                *psession = session;
                return resource;
            }
            Z_ADDREF_P(zresource);
            *presource = Z_RES_P(zresource);
            *psession = session;
            return resource;
        }
    }

    /* Fallback on finding it in the context */
    if (ZSTR_VAL(resource->host)[0] == 0 && context && psftp &&
        (tmpzval = php_stream_context_get_option(context, "ssh2", "sftp")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_RESOURCE) {
        php_ssh2_sftp_data *sftp_data;
        sftp_data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(tmpzval), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp);
        if (sftp_data) {
            if (!php_ssh2_session_is_open(sftp_data->session_rsrc)) {
                php_url_free(resource);
                return NULL;
            }

            Z_ADDREF_P(tmpzval);
            *psftp_rsrc = Z_RES_P(tmpzval);
            *psftp = sftp_data->sftp;
            *presource = sftp_data->session_rsrc;
            *psession = sftp_data->session;
            return resource;
        }
    }
    if (ZSTR_VAL(resource->host)[0] == 0 && context &&
        (tmpzval = php_stream_context_get_option(context, "ssh2", "session")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_RESOURCE) {
        session = (LIBSSH2_SESSION *) zend_fetch_resource(Z_RES_P(tmpzval), PHP_SSH2_SESSION_RES_NAME, le_ssh2_session);
        if (session) {
            if (psftp) {
                /* We need an SFTP layer too! */
                LIBSSH2_SFTP *sftp = libssh2_sftp_init(session);
                php_ssh2_sftp_data *sftp_data;

                if (!sftp) {
                    php_url_free(resource);
                    return NULL;
                }
                sftp_data = (php_ssh2_sftp_data *) emalloc(sizeof(php_ssh2_sftp_data));
                sftp_data->sftp = sftp;
                sftp_data->session = session;
                sftp_data->session_rsrc = Z_RES_P(tmpzval);
                Z_ADDREF_P(tmpzval);
                *psftp_rsrc = zend_register_resource(sftp_data, le_ssh2_sftp);
                *psftp = sftp;
                *presource = Z_RES_P(tmpzval);
                *psession = session;
                return resource;
            }
            Z_ADDREF_P(tmpzval);
            *psession = session;
            *presource = Z_RES_P(tmpzval);
            return resource;
        }
    }

    /* Make our own connection then */
    if (!resource->port) {
        resource->port = 22;
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "methods")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_ARRAY) {
        methods = tmpzval;
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "callbacks")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_ARRAY) {
        callbacks = tmpzval;
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "username")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_STRING) {
        username = Z_STRVAL_P(tmpzval);
        username_len = Z_STRLEN_P(tmpzval);
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "password")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_STRING) {
        password = Z_STRVAL_P(tmpzval);
        password_len = Z_STRLEN_P(tmpzval);
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "pubkey_file")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_STRING) {
        pubkey_file = Z_STRVAL_P(tmpzval);
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "privkey_file")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_STRING) {
        privkey_file = Z_STRVAL_P(tmpzval);
    }

    if (resource->user) {
        int len = ZSTR_LEN(resource->user);

        if (len) {
            username = ZSTR_VAL(resource->user);
            username_len = len;
        }
    }

    if (resource->pass) {
        int len = ZSTR_LEN(resource->pass);

        if (len) {
            password = ZSTR_VAL(resource->pass);
            password_len = len;
        }
    }

    if (!username) {
        /* username is a minimum */
        php_url_free(resource);
        return NULL;
    }

    if (pubkey_file && privkey_file &&
        (php_check_open_basedir(pubkey_file) || php_check_open_basedir(privkey_file))) {
        php_url_free(resource);
        return NULL;
    }

    session = php_ssh2_session_connect(ZSTR_VAL(resource->host), resource->port, methods, callbacks);
    if (!session) {
        /* Unable to connect! */
        php_url_free(resource);
        return NULL;
    }

    ZVAL_RES(&zsession, zend_register_resource(session, le_ssh2_session));

    /* Authenticate */
    if (pubkey_file && privkey_file) {
        /* Attempt pubkey authentication */
        if (!libssh2_userauth_publickey_fromfile(session, username, pubkey_file, privkey_file, password)) {
            goto session_authed;
        }
    }

    if (password) {
        /* Attempt password authentication */
        if (libssh2_userauth_password_ex(session, username, username_len, password, password_len, NULL) == 0) {
            goto session_authed;
        }
    }

    /* Auth failure */
    php_url_free(resource);
    zend_list_delete(Z_RES(zsession));
    return NULL;

session_authed:
    if (psftp && psftp_rsrc) {
        LIBSSH2_SFTP *sftp;

        sftp = libssh2_sftp_init(session);
        if (!sftp) {
            php_url_free(resource);
            zend_list_delete(Z_RES(zsession));
            return NULL;
        }

        sftp_data = (php_ssh2_sftp_data *) emalloc(sizeof(php_ssh2_sftp_data));
        sftp_data->session = session;
        sftp_data->sftp = sftp;
        sftp_data->session_rsrc = Z_RES(zsession);
        *psftp_rsrc = zend_register_resource(sftp_data, le_ssh2_sftp);
        *psftp = sftp;
    }

    *presource = Z_RES(zsession);
    *psession = session;

    return resource;
}
/* }}} */

/* *****************
 * Shell Wrapper *
 ***************** */

static inline void php_ssh2_release_channel_if_open(zend_resource *session_rsrc, LIBSSH2_CHANNEL *channel) {
    if (php_ssh2_session_is_open(session_rsrc)) {
        ssh2_release_channel(static_cast<LIBSSH2_SESSION *>(session_rsrc->ptr), channel);
    }
}

/* {{{ php_ssh2_shell_open
 * Make a stream from a session
 */
static php_stream *php_ssh2_shell_open(LIBSSH2_SESSION *session,
                                       zend_resource *resource,
                                       const char *term,
                                       int term_len,
                                       zval *environment,
                                       long width,
                                       long height,
                                       long type) {
    LIBSSH2_CHANNEL *channel;
    php_ssh2_channel_data *channel_data;
    php_stream *stream;

    channel = libssh2_channel_open_session(session);
    if (!channel) {
        php_error_docref(NULL, E_WARNING, "Unable to request a channel from remote host");
        return NULL;
    }

    if (environment) {
        zend_string *key;
        zval *value;

        ZEND_HASH_FOREACH_STR_KEY_VAL(Z_ARRVAL_P(environment), key, value) {
            if (key) {
                zval copyval = *value;

                zval_copy_ctor(&copyval);
                convert_to_string(&copyval);
                if (!php_ssh2_session_is_open(resource)) {
                    zval_ptr_dtor_nogc(&copyval);
                    return NULL;
                }

                if (libssh2_channel_setenv_ex(channel, key->val, key->len, Z_STRVAL(copyval), Z_STRLEN(copyval))) {
                    php_error_docref(
                        NULL, E_WARNING, "Failed setting environment variable %s on remote end", ZSTR_VAL(key));
                }
                zval_ptr_dtor_nogc(&copyval);
            } else {
                php_error_docref(NULL, E_NOTICE, "Skipping numeric index in environment array");
            }
            if (!php_ssh2_session_is_open(resource)) {
                return NULL;
            }
        } ZEND_HASH_FOREACH_END();
    }

    if (type == PHP_SSH2_TERM_UNIT_CHARS) {
        if (libssh2_channel_request_pty_ex(channel, term, term_len, NULL, 0, width, height, 0, 0)) {
            php_error_docref(NULL, E_WARNING, "Failed allocating %s pty at %ldx%ld characters", term, width, height);
            php_ssh2_release_channel_if_open(resource, channel);
            return NULL;
        }
    } else {
        if (libssh2_channel_request_pty_ex(channel, term, term_len, NULL, 0, 0, 0, width, height)) {
            php_error_docref(NULL, E_WARNING, "Failed allocating %s pty at %ldx%ld pixels", term, width, height);
            php_ssh2_release_channel_if_open(resource, channel);
            return NULL;
        }
    }

    if (libssh2_channel_shell(channel)) {
        php_error_docref(NULL, E_WARNING, "Unable to request shell from remote host");
        php_ssh2_release_channel_if_open(resource, channel);
        return NULL;
    }

    /* Turn it into a stream */
    channel_data = php_ssh2_channel_data_create(channel, resource, true);

    stream = php_stream_alloc(&php_ssh2_channel_stream_ops, channel_data, 0, "r+");

    return stream;
}
/* }}} */

/* {{{ php_ssh2_fopen_wrapper_shell
 * ssh2.shell:// fopen wrapper
 */
static php_stream *php_ssh2_fopen_wrapper_shell(php_stream_wrapper *wrapper,
                                                const char *path,
                                                const char *mode,
                                                int options,
                                                zend_string **opened_path,
                                                php_stream_context *context STREAMS_DC) {
    LIBSSH2_SESSION *session = NULL;
    php_stream *stream;
    zval *tmpzval, *environment = NULL;
    const char *terminal = PHP_SSH2_DEFAULT_TERMINAL;
    zend_long width = PHP_SSH2_DEFAULT_TERM_WIDTH;
    zend_long height = PHP_SSH2_DEFAULT_TERM_HEIGHT;
    zend_long type = PHP_SSH2_DEFAULT_TERM_UNIT;
    zend_resource *rsrc = NULL;
    int terminal_len = sizeof(PHP_SSH2_DEFAULT_TERMINAL) - 1;
    php_url *resource;
    char *s;

    resource = php_ssh2_fopen_wraper_parse_path(path, "shell", context, &session, &rsrc, NULL, NULL);
    if (!resource || !session) {
        return NULL;
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "env")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_ARRAY) {
        environment = tmpzval;
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "term")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_STRING) {
        terminal = Z_STRVAL_P(tmpzval);
        terminal_len = Z_STRLEN_P(tmpzval);
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "term_width")) != NULL) {
        width = zval_get_long(tmpzval);
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "term_height")) != NULL) {
        height = zval_get_long(tmpzval);
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "term_units")) != NULL) {
        type = zval_get_long(tmpzval);
    }

    s = resource->path ? ZSTR_VAL(resource->path) : NULL;

    if (s && s[0] == '/') {
        /* Terminal type encoded into URL overrides context terminal type */
        char *p;

        s++;
        p = strchr(s, '/');
        if (p) {
            if (p - s) {
                terminal = s;
                terminal_len = p - terminal;
                s += terminal_len + 1;
            } else {
                /* "null" terminal given, skip it */
                s++;
            }
        } else {
            int len;

            if ((len = strlen(s))) {
                terminal = s;
                terminal_len = len;
                s += len;
            }
        }
    }

    /* TODO: Accept resolution and environment vars as URL style parameters
     * ssh2.shell://hostorresource/terminal/99x99c?envvar=envval&envvar=envval....
     */
    stream = php_ssh2_shell_open(session, rsrc, terminal, terminal_len, environment, width, height, type);
    if (!stream) {
        zend_list_delete(rsrc);
    }
    php_url_free(resource);

    return stream;
}
/* }}} */

static php_stream_wrapper_ops php_ssh2_shell_stream_wops = {php_ssh2_fopen_wrapper_shell,
                                                            NULL, /* stream_close */
                                                            NULL, /* stat */
                                                            NULL, /* stat_url */
                                                            NULL, /* opendir */
                                                            "ssh2.shell"};

php_stream_wrapper php_ssh2_stream_wrapper_shell = {&php_ssh2_shell_stream_wops, NULL, 0};

/* {{{ proto stream ssh2_shell(resource session[, string term_type[, array env[, int width, int height[, int
 * width_height_type]]]]) Open a shell at the remote end and allocate a channel for it
 */
PHP_FUNCTION(ssh2_shell) {
    LIBSSH2_SESSION *session;
    php_stream *stream;
    zval *zsession;
    zval *environment = NULL;
    const char *term = PHP_SSH2_DEFAULT_TERMINAL;
    size_t term_len = sizeof(PHP_SSH2_DEFAULT_TERMINAL) - 1;
    zend_long width = PHP_SSH2_DEFAULT_TERM_WIDTH;
    zend_long height = PHP_SSH2_DEFAULT_TERM_HEIGHT;
    zend_long type = PHP_SSH2_DEFAULT_TERM_UNIT;
    int argc = ZEND_NUM_ARGS();

    if (argc == 4) {
        php_error_docref(NULL, E_WARNING, "width specified without height parameter");
        RETURN_FALSE;
    }

    if (zend_parse_parameters(argc, "r|sa!lll", &zsession, &term, &term_len, &environment, &width, &height, &type) ==
        FAILURE) {
        return;
    }

    SSH2_FETCH_AUTHENTICATED_SESSION(session, zsession);

    stream = php_ssh2_shell_open(session, Z_RES_P(zsession), term, term_len, environment, width, height, type);
    if (!stream) {
        RETURN_FALSE;
    }

    /* Ensure that channels are freed BEFORE the sessions they belong to */
    Z_ADDREF_P(zsession);

    php_stream_to_zval(stream, return_value);
}
/* }}} */

PHP_FUNCTION(ssh2_shell_resize) {
    zend_long width;
    zend_long height;
    zend_long width_px = 0;
    zend_long height_px = 0;
    zval *zparent;
    php_stream *parent;
    php_ssh2_channel_data *data;

    int argc = ZEND_NUM_ARGS();

    if (zend_parse_parameters(argc, "rll|ll", &zparent, &width, &height, &width_px, &height_px) == FAILURE) {
        return;
    }

    php_stream_from_zval(parent, zparent);

    if (parent->ops != &php_ssh2_channel_stream_ops) {
        php_error_docref(NULL, E_WARNING, "Provided stream is not of type " PHP_SSH2_CHANNEL_STREAM_NAME);
        RETURN_FALSE;
    }

    data = (php_ssh2_channel_data *) parent->abstract;

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = ssh2_get_session(data);

    libssh2_channel_request_pty_size_ex(data->channel, width, height, width_px, height_px);

    RETURN_TRUE;
}

/* ****************
 * Exec Wrapper *
 **************** */

/* {{{ php_ssh2_exec_command
 * Make a stream from a session
 */
static php_stream *php_ssh2_exec_command(LIBSSH2_SESSION *session,
                                         zend_resource *rsrc,
                                         char *command,
                                         char *term,
                                         int term_len,
                                         zval *environment,
                                         long width,
                                         long height,
                                         long type) {
    LIBSSH2_CHANNEL *channel;
    php_ssh2_channel_data *channel_data;
    php_stream *stream;

    channel = libssh2_channel_open_session(session);
    if (!channel) {
        php_error_docref(NULL, E_WARNING, "Unable to request a channel from remote host");
        return NULL;
    }

    if (environment) {
        zend_string *key;
        zval *value;

        ZEND_HASH_FOREACH_STR_KEY_VAL(Z_ARRVAL_P(environment), key, value) {
            if (key) {
                zval copyval = *value;

                zval_copy_ctor(&copyval);
                convert_to_string(&copyval);
                if (!php_ssh2_session_is_open(rsrc)) {
                    zval_ptr_dtor_nogc(&copyval);
                    return NULL;
                }
                if (libssh2_channel_setenv_ex(channel, key->val, key->len, Z_STRVAL(copyval), Z_STRLEN(copyval))) {
                    php_error_docref(
                        NULL, E_WARNING, "Failed setting environment variable %s on remote end", ZSTR_VAL(key));
                }
                zval_ptr_dtor_nogc(&copyval);
            } else {
                php_error_docref(NULL, E_NOTICE, "Skipping numeric index in environment array");
            }
            if (!php_ssh2_session_is_open(rsrc)) {
                return NULL;
            }
        } ZEND_HASH_FOREACH_END();
    }

    if (term) {
        if (type == PHP_SSH2_TERM_UNIT_CHARS) {
            if (libssh2_channel_request_pty_ex(channel, term, term_len, NULL, 0, width, height, 0, 0)) {
                php_error_docref(
                    NULL, E_WARNING, "Failed allocating %s pty at %ldx%ld characters", term, width, height);
                php_ssh2_release_channel_if_open(rsrc, channel);
                return NULL;
            }
        } else {
            if (libssh2_channel_request_pty_ex(channel, term, term_len, NULL, 0, 0, 0, width, height)) {
                php_error_docref(NULL, E_WARNING, "Failed allocating %s pty at %ldx%ld pixels", term, width, height);
                php_ssh2_release_channel_if_open(rsrc, channel);
                return NULL;
            }
        }
    }

    if (libssh2_channel_exec(channel, command)) {
        php_error_docref(NULL, E_WARNING, "Unable to request command execution on remote host");
        php_ssh2_release_channel_if_open(rsrc, channel);
        return NULL;
    }

    /* Turn it into a stream */
    channel_data = php_ssh2_channel_data_create(channel, rsrc, true);

    stream = php_stream_alloc(&php_ssh2_channel_stream_ops, channel_data, 0, "r+");

    return stream;
}
/* }}} */

/* {{{ php_ssh2_fopen_wrapper_exec
 * ssh2.exec:// fopen wrapper
 */
static php_stream *php_ssh2_fopen_wrapper_exec(php_stream_wrapper *wrapper,
                                               const char *path,
                                               const char *mode,
                                               int options,
                                               zend_string **opened_path,
                                               php_stream_context *context STREAMS_DC) {
    LIBSSH2_SESSION *session = NULL;
    php_stream *stream;
    zval *tmpzval, *environment = NULL;
    zend_resource *rsrc = NULL;
    php_url *resource;
    char *terminal = NULL;
    int terminal_len = 0;
    long width = PHP_SSH2_DEFAULT_TERM_WIDTH;
    long height = PHP_SSH2_DEFAULT_TERM_HEIGHT;
    long type = PHP_SSH2_DEFAULT_TERM_UNIT;

    resource = php_ssh2_fopen_wraper_parse_path(path, "exec", context, &session, &rsrc, NULL, NULL);
    if (!resource || !session) {
        return NULL;
    }
    if (!resource->path) {
        php_url_free(resource);
        zend_list_delete(rsrc);
        return NULL;
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "env")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_ARRAY) {
        environment = tmpzval;
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "term")) != NULL &&
        Z_TYPE_P(tmpzval) == IS_STRING) {
        terminal = Z_STRVAL_P(tmpzval);
        terminal_len = Z_STRLEN_P(tmpzval);
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "term_width")) != NULL) {
        width = zval_get_long(tmpzval);
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "term_height")) != NULL) {
        height = zval_get_long(tmpzval);
    }

    if (context && (tmpzval = php_stream_context_get_option(context, "ssh2", "term_units")) != NULL) {
        type = zval_get_long(tmpzval);
    }

    stream = php_ssh2_exec_command(
        session, rsrc, ZSTR_VAL(resource->path) + 1, terminal, terminal_len, environment, width, height, type);
    if (!stream) {
        zend_list_delete(rsrc);
    }
    php_url_free(resource);

    return stream;
}
/* }}} */

static php_stream_wrapper_ops php_ssh2_exec_stream_wops = {php_ssh2_fopen_wrapper_exec,
                                                           NULL, /* stream_close */
                                                           NULL, /* stat */
                                                           NULL, /* stat_url */
                                                           NULL, /* opendir */
                                                           "ssh2.exec"};

php_stream_wrapper php_ssh2_stream_wrapper_exec = {&php_ssh2_exec_stream_wops, NULL, 0};

/* {{{ proto stream ssh2_exec(resource session, string command[, string pty[, array env[, int width[, int height[, int
 * width_height_type]]]]]) Execute a command at the remote end and allocate a channel for it
 *
 * This function has a dirty little secret.... pty and env can be in either order.... shhhh... don't tell anyone
 */
PHP_FUNCTION(ssh2_exec) {
    LIBSSH2_SESSION *session;
    php_stream *stream;
    zval *zsession;
    zval *environment = NULL;
    zval *zpty = NULL;
    char *command;
    size_t command_len;
    zend_long width = PHP_SSH2_DEFAULT_TERM_WIDTH;
    zend_long height = PHP_SSH2_DEFAULT_TERM_HEIGHT;
    zend_long type = PHP_SSH2_DEFAULT_TERM_UNIT;
    char *term = NULL;
    int term_len = 0;

    if (zend_parse_parameters(ZEND_NUM_ARGS(),
                              "rs|z!z!lll",
                              &zsession,
                              &command,
                              &command_len,
                              &zpty,
                              &environment,
                              &width,
                              &height,
                              &type) == FAILURE) {
        return;
    }

    if (zpty && Z_TYPE_P(zpty) == IS_ARRAY) {
        /* Swap pty and environment -- old call style */
        zval *tmp = zpty;
        zpty = environment;
        environment = tmp;
    }

    if (environment && Z_TYPE_P(environment) != IS_ARRAY) {
        php_error_docref(NULL, E_WARNING, "ssh2_exec() expects arg 4 to be of type array");
        RETURN_FALSE;
    }

    if (zpty) {
        convert_to_string(zpty);
        term = Z_STRVAL_P(zpty);
        term_len = Z_STRLEN_P(zpty);
    }

    SSH2_FETCH_AUTHENTICATED_SESSION(session, zsession);

    stream =
        php_ssh2_exec_command(session, Z_RES_P(zsession), command, term, term_len, environment, width, height, type);
    if (!stream) {
        RETURN_FALSE;
    }

    /* Ensure that channels are freed BEFORE the sessions they belong to */
    Z_ADDREF_P(zsession);

    php_stream_to_zval(stream, return_value);
}
/* }}} */

/* ***************
 * SCP Wrapper *
 *************** */

/* {{{ php_ssh2_scp_xfer
 * Make a stream from a session
 */
static php_stream *php_ssh2_scp_xfer(LIBSSH2_SESSION *session, zend_resource *rsrc, char *filename) {
    LIBSSH2_CHANNEL *channel;
    php_ssh2_channel_data *channel_data;
    php_stream *stream;

#ifdef SW_USE_SSH2_ASYNC_HOOK
    php_ssh2_session_data *session_res = libssh2_session_abstract(session);
#endif
    channel = libssh2_scp_recv(session, filename, NULL);
    if (!channel) {
        if (php_ssh2_session_is_open(rsrc)) {
            char *error;
            libssh2_session_last_error(session, &error, NULL, 0);
            php_error_docref(NULL, E_WARNING, "Unable to request a channel from remote host: %s", error);
        } else {
            php_error_docref(NULL, E_WARNING, "Unable to request a channel from remote host");
        }
        return NULL;
    }

    /* Turn it into a stream */
    channel_data = php_ssh2_channel_data_create(channel, rsrc, false);

    stream = php_stream_alloc(&php_ssh2_channel_stream_ops, channel_data, 0, "r");

    return stream;
}
/* }}} */

/* {{{ php_ssh2_fopen_wrapper_scp
 * ssh2.scp:// fopen wrapper (Read mode only, if you want to know why write mode isn't supported as a stream, take a
 * look at the SCP protocol)
 */
static php_stream *php_ssh2_fopen_wrapper_scp(php_stream_wrapper *wrapper,
                                              const char *path,
                                              const char *mode,
                                              int options,
                                              zend_string **opened_path,
                                              php_stream_context *context STREAMS_DC) {
    LIBSSH2_SESSION *session = NULL;
    php_stream *stream;
    zend_resource *rsrc = NULL;
    php_url *resource;

    if (strchr(mode, '+') || strchr(mode, 'a') || strchr(mode, 'w')) {
        return NULL;
    }

    resource = php_ssh2_fopen_wraper_parse_path(path, "scp", context, &session, &rsrc, NULL, NULL);
    if (!resource || !session) {
        return NULL;
    }
    if (!resource->path) {
        php_url_free(resource);
        zend_list_delete(rsrc);
        return NULL;
    }

    stream = php_ssh2_scp_xfer(session, rsrc, ZSTR_VAL(resource->path));
    if (!stream) {
        zend_list_delete(rsrc);
    }
    php_url_free(resource);

    return stream;
}
/* }}} */

static php_stream_wrapper_ops php_ssh2_scp_stream_wops = {php_ssh2_fopen_wrapper_scp,
                                                          NULL, /* stream_close */
                                                          NULL, /* stat */
                                                          NULL, /* stat_url */
                                                          NULL, /* opendir */
                                                          "ssh2.scp"};

php_stream_wrapper php_ssh2_stream_wrapper_scp = {&php_ssh2_scp_stream_wops, NULL, 0};

static bool php_ssh2_scp_ignore_stderr(LIBSSH2_SESSION *session,
                                       zend_resource *session_rsrc,
                                       LIBSSH2_CHANNEL *channel,
                                       const char *error_msg) {
    bool timed_out = false;
    if (!php_ssh2_session_is_open(session_rsrc)) {
        php_error_docref(NULL, E_WARNING, "%s", error_msg);
        return false;
    }

    // Nothing reads remote stderr, and unread extended data stops libssh2_channel_eof() from
    // reporting EOF. Flush explicitly because libssh2's extData2_state check skips its own flush.
    int rc = ssh2_async_call(
        session,
        [&]() { return libssh2_channel_handle_extended_data2(channel, LIBSSH2_CHANNEL_EXTENDED_DATA_IGNORE); },
        0,
        &timed_out);
    if (rc < 0 || !php_ssh2_session_is_open(session_rsrc)) {
        php_error_docref(NULL, E_WARNING, "%s", timed_out ? "Operation timed out" : error_msg);
        return false;
    }

    rc = ssh2_async_call(
        session,
        [&]() { return (libssh2_channel_flush_ex) (channel, LIBSSH2_CHANNEL_FLUSH_EXTENDED_DATA); },
        0,
        &timed_out);
    if (rc < 0 || !php_ssh2_session_is_open(session_rsrc)) {
        php_error_docref(NULL, E_WARNING, "%s", timed_out ? "Operation timed out" : error_msg);
        return false;
    }

    return true;
}

// libssh2 may return zero without EOF. Yield until the channel can make progress.
static int php_ssh2_scp_read(LIBSSH2_SESSION *session,
                             zend_resource *session_rsrc,
                             LIBSSH2_CHANNEL *channel,
                             char *buffer,
                             size_t length,
                             bool *timed_out = nullptr) {
    if (!php_ssh2_session_is_open(session_rsrc)) {
        return LIBSSH2_ERROR_SOCKET_NONE;
    }

    return ssh2_async_call(
        session,
        [&]() -> int {
            auto n = php_ssh2_channel_read_raw(channel, 0, buffer, length);
            if (n == 0 && php_ssh2_session_is_open(session_rsrc) && !php_ssh2_channel_eof_raw(channel)) {
                return LIBSSH2_ERROR_EAGAIN;
            }
            return (int) n;
        },
        0,
        timed_out);
}

// SCP terminates the payload with a status byte and, on error, a diagnostic line.
static bool php_ssh2_scp_read_status(LIBSSH2_SESSION *session,
                                     zend_resource *session_rsrc,
                                     LIBSSH2_CHANNEL *channel,
                                     const char *eof_error) {
    char status;
    bool timed_out = false;
    if (php_ssh2_scp_read(session, session_rsrc, channel, &status, 1, &timed_out) != 1) {
        php_error_docref(NULL, E_WARNING, "%s", timed_out ? "Operation timed out" : eof_error);
        return false;
    }
    if (status == '\0') {
        return true;
    }

    char message[1024];
    size_t length = 0;
    if (status == '\001' || status == '\002') {
        while (length < sizeof(message) - 1) {
            auto n = php_ssh2_scp_read(session, session_rsrc, channel, message + length, sizeof(message) - 1 - length);
            if (n <= 0) {
                break;
            }
            auto *newline = static_cast<char *>(memchr(message + length, '\n', n));
            if (newline) {
                length = newline - message;
                break;
            }
            length += n;
        }
    }
    if (length > 0 && message[length - 1] == '\r') {
        length--;
    }
    message[length] = '\0';
    php_error_docref(NULL, E_WARNING, "%s", length ? message : eof_error);
    return false;
}

static void php_ssh2_scp_write_error(zend_resource *session_rsrc, int error, bool timed_out) {
    if (timed_out) {
        php_error_docref(NULL, E_WARNING, "Operation timed out");
        return;
    }

    switch (error) {
    case LIBSSH2_ERROR_ALLOC:
        php_error_docref(NULL, E_WARNING, "An internal memory allocation call failed");
        break;
    case LIBSSH2_ERROR_CHANNEL_CLOSED:
        php_error_docref(NULL, E_WARNING, "The channel has been closed");
        break;
    case LIBSSH2_ERROR_CHANNEL_EOF_SENT:
        php_error_docref(NULL, E_WARNING, "The channel has been requested to be closed");
        break;
    case LIBSSH2_ERROR_SOCKET_SEND:
    case LIBSSH2_ERROR_SOCKET_NONE:
        php_error_docref(NULL, E_WARNING, "Unable to send data on socket");
        break;
    default:
        char *message = NULL;
        if (php_ssh2_session_is_open(session_rsrc)) {
            libssh2_session_last_error(static_cast<LIBSSH2_SESSION *>(session_rsrc->ptr), &message, NULL, 0);
        }
        php_error_docref(NULL, E_WARNING, "Unable to send data on socket: %s", message ? message : "Unknown error");
    }
}

static int php_ssh2_scp_write(zend_resource *session_rsrc,
                              LIBSSH2_CHANNEL *channel,
                              const char *buffer,
                              size_t length) {
    for (;;) {
        auto n = php_ssh2_channel_write_raw(channel, 0, buffer, length);
        if (n != 0 && n != LIBSSH2_ERROR_EAGAIN) {
            return (int) n;
        }
        if (!php_ssh2_session_is_open(session_rsrc)) {
            return LIBSSH2_ERROR_SOCKET_NONE;
        }
        if (libssh2_channel_window_write(channel) > 0) {
            return n == 0 ? LIBSSH2_ERROR_SOCKET_SEND : LIBSSH2_ERROR_EAGAIN;
        }

        // An unread SCP error can mask EOF in libssh2_channel_eof(). Probe the peer directly.
        int rc = libssh2_channel_wait_eof(channel);
        if (rc != LIBSSH2_ERROR_EAGAIN) {
            return rc == 0 ? LIBSSH2_ERROR_CHANNEL_CLOSED : rc;
        }
        if (!php_ssh2_session_is_open(session_rsrc)) {
            return LIBSSH2_ERROR_SOCKET_NONE;
        }
        // wait_eof() may have consumed a window adjustment. Retry the same bytes before polling.
        if (libssh2_channel_window_write(channel) == 0) {
            return LIBSSH2_ERROR_EAGAIN;
        }
    }
}

static bool php_ssh2_scp_write_all(LIBSSH2_SESSION *session,
                                   zend_resource *session_rsrc,
                                   LIBSSH2_CHANNEL *channel,
                                   const char *buffer,
                                   size_t length) {
    while (length > 0) {
        if (!php_ssh2_session_is_open(session_rsrc)) {
            php_ssh2_scp_write_error(session_rsrc, LIBSSH2_ERROR_SOCKET_NONE, false);
            return false;
        }
        bool timed_out = false;
        int n = ssh2_async_call(
            session, [&]() { return php_ssh2_scp_write(session_rsrc, channel, buffer, length); }, 0, &timed_out);
        if (n <= 0) {
            php_ssh2_scp_write_error(session_rsrc, n, timed_out);
            return false;
        }
        buffer += n;
        length -= n;
    }
    return true;
}

/* {{{ proto bool ssh2_scp_recv(resource session, string remote_file, string local_file)
 * Request a file via SCP
 */
PHP_FUNCTION(ssh2_scp_recv) {
    LIBSSH2_SESSION *session;
    LIBSSH2_CHANNEL *remote_file;
    struct stat sb;
    php_stream *local_file = NULL;
    zval *zsession;
    char *remote_filename, *local_filename;
    size_t remote_filename_len, local_filename_len;
    bool ok = false;

    if (zend_parse_parameters(ZEND_NUM_ARGS(),
                              "rss",
                              &zsession,
                              &remote_filename,
                              &remote_filename_len,
                              &local_filename,
                              &local_filename_len) == FAILURE) {
        return;
    }

    SSH2_FETCH_AUTHENTICATED_SESSION(session, zsession);
    auto *session_rsrc = Z_RES_P(zsession);

    remote_file = libssh2_scp_recv(session, remote_filename, &sb);
    if (!remote_file) {
        php_error_docref(NULL, E_WARNING, "Unable to receive remote file");
        RETURN_FALSE;
    }

    if (!php_ssh2_scp_ignore_stderr(session, session_rsrc, remote_file, "Error reading from remote file")) {
        goto cleanup;
    }

    local_file = php_stream_open_wrapper(local_filename, "wb", REPORT_ERRORS, NULL);
    if (!local_file) {
        php_error_docref(NULL, E_WARNING, "Unable to write to local file");
        goto cleanup;
    }

    while (sb.st_size) {
        char buffer[8192];
        auto bytes_read = php_ssh2_scp_read(session, session_rsrc, remote_file, buffer, MIN(8192, sb.st_size));
        if (bytes_read <= 0 || !php_ssh2_session_is_open(session_rsrc)) {
            php_error_docref(NULL, E_WARNING, "Error reading from remote file");
            goto cleanup;
        }
        auto bytes_written = php_stream_write(local_file, buffer, bytes_read);
        if (bytes_written < 0) {
            php_error_docref(NULL, E_WARNING, "Error writing to local file");
            goto cleanup;
        }
        if (bytes_read != bytes_written) {
            php_error_docref(
                NULL, E_WARNING, "Mismatch in bytes read from remote file and bytes written to local file");
            goto cleanup;
        }
        sb.st_size -= bytes_read;
    }

    if (!php_ssh2_scp_read_status(session, session_rsrc, remote_file, "Error reading from remote file")) {
        goto cleanup;
    }
    // Acknowledge completion so the remote scp process exits cleanly.
    if (!php_ssh2_scp_write_all(session, session_rsrc, remote_file, "\0", 1)) {
        goto cleanup;
    }

    ok = true;

cleanup:
    php_ssh2_release_channel_if_open(session_rsrc, remote_file);
    if (local_file) {
        php_stream_close(local_file);
    }
    RETURN_BOOL(ok);
}
/* }}} */

/* {{{ proto bool ssh2_scp_send(resource session, string local_file, string remote_file[, int create_mode = 0644])
 * Send a file via SCP
 */
PHP_FUNCTION(ssh2_scp_send) {
    LIBSSH2_SESSION *session;
    LIBSSH2_CHANNEL *remote_file = NULL;
    php_stream *local_file;
    zval *zsession;
    char *local_filename, *remote_filename;
    size_t local_filename_len, remote_filename_len;
    zend_long create_mode = 0644;
    php_stream_statbuf ssb;
    int argc = ZEND_NUM_ARGS();
    bool ok = false;

    if (zend_parse_parameters(argc,
                              "rss|l",
                              &zsession,
                              &local_filename,
                              &local_filename_len,
                              &remote_filename,
                              &remote_filename_len,
                              &create_mode) == FAILURE) {
        return;
    }

    SSH2_FETCH_AUTHENTICATED_SESSION(session, zsession);
    auto *session_rsrc = Z_RES_P(zsession);

    local_file = php_stream_open_wrapper(local_filename, "rb", REPORT_ERRORS, NULL);
    if (!local_file) {
        php_error_docref(NULL, E_WARNING, "Unable to read source file");
        RETURN_FALSE;
    }

    if (php_stream_stat(local_file, &ssb)) {
        php_error_docref(NULL, E_WARNING, "Failed statting local file");
        goto cleanup;
    }

    if (!php_ssh2_session_is_open(session_rsrc)) {
        php_error_docref(NULL, E_WARNING, "Failure creating remote file");
        goto cleanup;
    }

    if (argc < 4) {
        create_mode = ssb.sb.st_mode & 0777;
    }

    remote_file =
        libssh2_scp_send_ex(session, remote_filename, create_mode, ssb.sb.st_size, ssb.sb.st_mtime, ssb.sb.st_atime);
    if (!remote_file) {
        if (php_ssh2_session_is_open(session_rsrc)) {
            char *error_msg = NULL;
            int last_error = libssh2_session_last_error(session, &error_msg, NULL, 0);
            php_error_docref(NULL, E_WARNING, "Failure creating remote file: %s (%d)", error_msg, last_error);
        } else {
            php_error_docref(NULL, E_WARNING, "Failure creating remote file");
        }
        goto cleanup;
    }

    if (!php_ssh2_scp_ignore_stderr(session, session_rsrc, remote_file, "Unable to send data on socket")) {
        goto cleanup;
    }

    while (ssb.sb.st_size) {
        char buffer[8192];
        ssize_t toread = MIN(8192, ssb.sb.st_size);
        ssize_t bytesread = php_stream_read(local_file, buffer, toread);

        if (bytesread <= 0 || bytesread > toread) {
            php_error_docref(NULL, E_WARNING, "Failed copying file 2");
            goto cleanup;
        }

        if (!php_ssh2_scp_write_all(session, session_rsrc, remote_file, buffer, (size_t) bytesread)) {
            goto cleanup;
        }
        ssb.sb.st_size -= bytesread;
    }

    // Send SCP's trailing NUL byte so the remote side applies timestamps and reports write errors,
    // then wait for its final status reply.
    if (!php_ssh2_scp_write_all(session, session_rsrc, remote_file, "\0", 1)) {
        goto cleanup;
    }
    if (!php_ssh2_scp_read_status(session, session_rsrc, remote_file, "Error waiting for remote confirmation")) {
        goto cleanup;
    }

    ok = true;

cleanup:
    php_stream_close(local_file);
    if (remote_file) {
        php_ssh2_release_channel_if_open(session_rsrc, remote_file);
    }
    RETURN_BOOL(ok);
}
/* }}} */

/* ***************************
 * Direct TCP/IP Transport *
 *************************** */

/* {{{ php_ssh2_direct_tcpip
 * Make a stream from a session
 */
static php_stream *php_ssh2_direct_tcpip(LIBSSH2_SESSION *session, zend_resource *rsrc, char *host, int port) {
    LIBSSH2_CHANNEL *channel;
    php_ssh2_channel_data *channel_data;
    php_stream *stream;

    channel = libssh2_channel_direct_tcpip(session, host, port);
    if (!channel) {
        php_error_docref(NULL, E_WARNING, "Unable to request a channel from remote host");
        return NULL;
    }

    /* Turn it into a stream */
    channel_data = php_ssh2_channel_data_create(channel, rsrc, false);

    stream = php_stream_alloc(&php_ssh2_channel_stream_ops, channel_data, 0, "r+");

    return stream;
}
/* }}} */

/* {{{ php_ssh2_fopen_wrapper_tunnel
 * ssh2.tunnel:// fopen wrapper
 */
static php_stream *php_ssh2_fopen_wrapper_tunnel(php_stream_wrapper *wrapper,
                                                 const char *path,
                                                 const char *mode,
                                                 int options,
                                                 zend_string **opened_path,
                                                 php_stream_context *context STREAMS_DC) {
    LIBSSH2_SESSION *session = NULL;
    php_stream *stream = NULL;
    php_url *resource;
    char *host = NULL;
    int port = 0;
    zend_resource *rsrc;

    resource = php_ssh2_fopen_wraper_parse_path(path, "tunnel", context, &session, &rsrc, NULL, NULL);
    if (!resource || !session) {
        return NULL;
    }

    if (resource->path && ZSTR_VAL(resource->path)[0] == '/') {
        char *colon;

        host = ZSTR_VAL(resource->path) + 1;
        if (*host == '[') {
            /* IPv6 Encapsulated Format */
            host++;
            colon = strstr(host, "]:");
            if (colon) {
                *colon = 0;
                colon += 2;
            }
        } else {
            colon = strchr(host, ':');
            if (colon) {
                *(colon++) = 0;
            }
        }
        if (colon) {
            port = atoi(colon);
        }
    }

    if ((port <= 0) || (port > 65535) || !host || (strlen(host) == 0)) {
        /* Invalid connection criteria */
        php_url_free(resource);
        zend_list_delete(rsrc);
        return NULL;
    }

    stream = php_ssh2_direct_tcpip(session, rsrc, host, port);
    if (!stream) {
        zend_list_delete(rsrc);
    }
    php_url_free(resource);

    return stream;
}
/* }}} */

static php_stream_wrapper_ops php_ssh2_tunnel_stream_wops = {php_ssh2_fopen_wrapper_tunnel,
                                                             NULL, /* stream_close */
                                                             NULL, /* stat */
                                                             NULL, /* stat_url */
                                                             NULL, /* opendir */
                                                             "ssh2.tunnel"};

php_stream_wrapper php_ssh2_stream_wrapper_tunnel = {&php_ssh2_tunnel_stream_wops, NULL, 0};

/* {{{ proto stream ssh2_tunnel(resource session, string host, int port)
 * Tunnel to remote TCP/IP host/port
 */
PHP_FUNCTION(ssh2_tunnel) {
    LIBSSH2_SESSION *session;
    php_stream *stream;
    zval *zsession;
    char *host;
    size_t host_len;
    zend_long port;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rsl", &zsession, &host, &host_len, &port) == FAILURE) {
        return;
    }

    SSH2_FETCH_AUTHENTICATED_SESSION(session, zsession);

    stream = php_ssh2_direct_tcpip(session, Z_RES_P(zsession), host, port);
    if (!stream) {
        RETURN_FALSE;
    }

    /* Ensure that channels are freed BEFORE the sessions they belong to */
    Z_ADDREF_P(zsession);

    php_stream_to_zval(stream, return_value);
}
/* }}} */

/* ******************
 * Generic Helper *
 ****************** */

/* {{{ proto stream ssh2_fetch_stream(stream channel, int streamid)
 * Fetch an extended data stream
 */
PHP_FUNCTION(ssh2_fetch_stream) {
    php_ssh2_channel_data *data, *stream_data;
    php_stream *parent, *stream;
    zval *zparent;
    zend_long streamid;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rl", &zparent, &streamid) == FAILURE) {
        return;
    }

    if (streamid < 0) {
        php_error_docref(NULL, E_WARNING, "Invalid stream ID requested");
        RETURN_FALSE;
    }

    php_stream_from_zval(parent, zparent);

    if (parent->ops != &php_ssh2_channel_stream_ops) {
        php_error_docref(NULL, E_WARNING, "Provided stream is not of type " PHP_SSH2_CHANNEL_STREAM_NAME);
        RETURN_FALSE;
    }

    data = (php_ssh2_channel_data *) parent->abstract;

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    php_ssh2_channel_state *state = php_ssh2_channel_ensure_state(data);

    if (state->refcount == 255) {
        php_error_docref(NULL, E_WARNING, "Too many streams associated to a single channel");
        RETURN_FALSE;
    }

    state->refcount++;

    stream_data = (php_ssh2_channel_data *) emalloc(sizeof(php_ssh2_channel_data));
    memcpy(stream_data, data, sizeof(php_ssh2_channel_data));
    stream_data->streamid = streamid;
    stream_data->timeout_event = false;
    stream_data->close_write_skipped = false;
    stream_data->read_failed_at_eof = false;
    stream_data->poll = {};

    stream = php_stream_alloc(&php_ssh2_channel_stream_ops, stream_data, 0, "r+");
    if (!stream) {
        efree(stream_data);
        state->refcount--;
        php_error_docref(NULL, E_WARNING, "Error opening substream");
        RETURN_FALSE;
    }

    php_stream_to_zval(stream, return_value);
}
/* }}} */

/* {{{ proto array|false|null ssh2_read_output(resource stdout, resource stderr[, int length[, float timeout]])
 * Read available output from a command channel's stdout and stderr streams in one coroutine
 */
PHP_FUNCTION(ssh2_read_output) {
    zval *zstdout, *zstderr;
    zend_long length = 8192;
    double timeout = -1;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rr|ld", &zstdout, &zstderr, &length, &timeout) == FAILURE) {
        return;
    }

    php_stream *stdout_stream, *stderr_stream;
    php_stream_from_zval(stdout_stream, zstdout);
    php_stream_from_zval(stderr_stream, zstderr);

    if (stdout_stream->ops != &php_ssh2_channel_stream_ops || stderr_stream->ops != &php_ssh2_channel_stream_ops) {
        php_error_docref(NULL, E_WARNING, "Provided streams must be of type " PHP_SSH2_CHANNEL_STREAM_NAME);
        RETURN_FALSE;
    }

    auto *stdout_data = static_cast<php_ssh2_channel_data *>(stdout_stream->abstract);
    auto *stderr_data = static_cast<php_ssh2_channel_data *>(stderr_stream->abstract);

    if (stdout_data->channel != stderr_data->channel || stdout_data->session_rsrc != stderr_data->session_rsrc) {
        php_error_docref(NULL, E_WARNING, "Provided streams must belong to the same SSH2 channel");
        RETURN_FALSE;
    }

    if (!stdout_data->wait_for_remote_close || !stderr_data->wait_for_remote_close) {
        php_error_docref(NULL, E_WARNING, "Provided streams must belong to an SSH2 command or shell channel");
        RETURN_FALSE;
    }

    if (stdout_data->streamid != 0 || stderr_data->streamid != SSH_EXTENDED_DATA_STDERR) {
        php_error_docref(
            NULL, E_WARNING, "Expected stdout (SSH2_STREAM_STDIO) and stderr (SSH2_STREAM_STDERR) streams");
        RETURN_FALSE;
    }

    if (length <= 0) {
        php_error_docref(NULL, E_WARNING, "Argument #3 ($length) must be greater than 0");
        RETURN_FALSE;
    }

    if (!std::isfinite(timeout) || timeout >= SW_TIMER_MAX_SEC) {
        php_error_docref(NULL, E_WARNING, "Argument #4 ($timeout) must be finite and less than %g", SW_TIMER_MAX_SEC);
        RETURN_FALSE;
    }

    if (stdout_data->poll.closing || stderr_data->poll.closing) {
        RETURN_FALSE;
    }

    zend_resource *session_rsrc = stdout_data->session_rsrc;
    if (!php_ssh2_session_is_open(session_rsrc)) {
        RETURN_FALSE;
    }

    LIBSSH2_CHANNEL *channel = stdout_data->channel;
    auto *session = ssh2_get_session(stdout_data);
    auto *socket = ssh2_get_socket(session);
    if (socket->has_bound()) {
        php_error_docref(NULL, E_WARNING, "Another coroutine is waiting on the SSH2 session socket");
        RETURN_FALSE;
    }

    stdout_data->timeout_event = false;
    stderr_data->timeout_event = false;

    auto read_stream = [&](php_stream *stream, php_ssh2_channel_data *data, zend::String &result, bool &failed) {
        if (stream->eof && stream->writepos <= stream->readpos) {
            // A failed read filter sets EOF too. The other stream may have produced output on that call.
#if PHP_VERSION_ID >= 80411 || (PHP_VERSION_ID >= 80324 && PHP_VERSION_ID < 80400)
            failed = failed || stream->fatal_error;
#else
            failed = failed || data->read_failed_at_eof;
#endif
            return;
        }
        StreamNoFcloseGuard stdout_guard(stdout_stream);
        StreamNoFcloseGuard stderr_guard(stderr_stream);
        const char was_blocking = data->is_blocking;
        data->is_blocking = 0;
        zend_string *chunk = php_stream_read_to_str(stream, static_cast<size_t>(length));
        data->is_blocking = was_blocking;
        if (!chunk) {
            data->read_failed_at_eof = stream->eof;
            failed = true;
            return;
        }
        if (ZSTR_LEN(chunk) > 0) {
            result = zend::String(chunk, false);
        } else {
            zend_string_release(chunk);
        }
    };

    const int64_t started = timeout > 0 ? swoole::time<std::chrono::microseconds>(true) : 0;
    bool rescanned = false;

    for (;;) {
        zend::String stdout_chunk;
        zend::String stderr_chunk;
        bool read_failed = false;
        const bool stderr_was_eof = stderr_stream->eof;
        const bool stderr_was_done = stderr_was_eof && stderr_stream->writepos <= stderr_stream->readpos;

        read_stream(stdout_stream, stdout_data, stdout_chunk, read_failed);
        if (EG(exception)) {
            return;
        }

        if (php_ssh2_session_is_open(session_rsrc)) {
            read_stream(stderr_stream, stderr_data, stderr_chunk, read_failed);
            if (EG(exception)) {
                return;
            }
        }

        if (stdout_chunk.get() || stderr_chunk.get()) {
            array_init_size(return_value, (stdout_chunk.get() ? 1 : 0) + (stderr_chunk.get() ? 1 : 0));
            if (stdout_chunk.get()) {
                add_index_str(return_value, 0, stdout_chunk.detach());
            }
            if (stderr_chunk.get()) {
                add_index_str(return_value, SSH_EXTENDED_DATA_STDERR, stderr_chunk.detach());
            }
            return;
        }

        if (read_failed || !php_ssh2_session_is_open(session_rsrc)) {
            RETURN_FALSE;
        }

        const bool stdout_done = stdout_stream->eof && stdout_stream->writepos <= stdout_stream->readpos;
        const bool stderr_done = stderr_stream->eof && stderr_stream->writepos <= stderr_stream->readpos;
        if (stdout_done && stderr_done) {
            RETURN_NULL();
        }

        // Reading stderr can pull stdout bytes or channel EOF off the socket after stdout returned EAGAIN.
        if (!rescanned && !stdout_done && !stderr_was_done) {
            const bool stderr_reached_eof = !stderr_was_eof && stderr_stream->eof;
            unsigned long read_avail = 0;
            if (!stderr_reached_eof) {
                libssh2_channel_window_read_ex(channel, &read_avail, NULL);
            }
            if (stderr_reached_eof || read_avail > 0) {
                rescanned = true;
                continue;
            }
        }

        if (timeout == 0) {
            array_init(return_value);
            return;
        }

        double remaining = -1;
        if (timeout > 0) {
            remaining = timeout - (swoole::time<std::chrono::microseconds>(true) - started) / 1000000.0;
            if (remaining <= 0) {
                stdout_data->timeout_event = true;
                stderr_data->timeout_event = true;
                array_init(return_value);
                return;
            }
        }

        if (!socket->is_connected()) {
            RETURN_FALSE;
        }

        auto *co = swoole::Coroutine::get_current_safe();

        const auto event = ssh2_get_event_type(session);
        stdout_data->poll.co = co;
        stdout_data->poll.socket = socket;
        stdout_data->poll.event = event;
        stderr_data->poll.co = co;
        stderr_data->poll.socket = socket;
        stderr_data->poll.event = event;

        const bool ready = socket->poll(event, remaining);

        stdout_data->poll.co = nullptr;
        stderr_data->poll.co = nullptr;
        const bool stdout_closing = stdout_data->poll.closing;
        const bool stderr_closing = stderr_data->poll.closing;
        const bool release_stdout = stdout_data->poll.release_on_return;
        const bool release_stderr = stderr_data->poll.release_on_return;
        if (release_stdout) {
            php_ssh2_channel_release(stdout_data);
        }
        if (release_stderr) {
            php_ssh2_channel_release(stderr_data);
        }
        if (stdout_closing || stderr_closing || !php_ssh2_session_is_open(session_rsrc)) {
            RETURN_FALSE;
        }
        if (!ready) {
            if (socket->is_timedout()) {
                stdout_data->timeout_event = true;
                stderr_data->timeout_event = true;
                array_init(return_value);
                return;
            }
            RETURN_FALSE;
        }

        rescanned = false;
    }
}
/* }}} */

#ifdef PHP_SSH2_CHANNEL_SIGNAL
/* {{{ proto bool ssh2_send_signal(stream channel, string signal)
 * Sends a signal to a stream.
 */
PHP_FUNCTION(ssh2_send_signal) {
    php_ssh2_channel_data *data;
    php_stream *parent;
    zval *zparent;
    zend_string *signal;
    int ssh2_ret;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rS", &zparent, &signal) == FAILURE) {
        return;
    }

    php_stream_from_zval(parent, zparent);
    if (parent->ops != &php_ssh2_channel_stream_ops) {
        php_error_docref(NULL, E_WARNING, "Provided stream is not of type " PHP_SSH2_CHANNEL_STREAM_NAME);
        RETURN_FALSE;
    }

    data = (php_ssh2_channel_data *) parent->abstract;
    if (!data) {
        php_error_docref(NULL, E_WARNING, "Abstract in stream is null");
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = ssh2_get_session(data);

    ssh2_ret = libssh2_channel_signal_ex(data->channel, ZSTR_VAL(signal), ZSTR_LEN(signal));
    if (ssh2_ret < 0) {
        php_error_docref(
            NULL, E_WARNING, "Couldn't send signal %s to channel (Return code %d)", ZSTR_VAL(signal), ssh2_ret);
        RETURN_FALSE;
    }

    RETURN_TRUE;
}
/* }}} */
#endif

/* {{{ proto stream ssh2_send_eof(stream channel)
 * Sends EOF to a stream. Primary use is to close stdin of an stdio stream.
 */
PHP_FUNCTION(ssh2_send_eof) {
    php_ssh2_channel_data *data;
    php_stream *parent;
    zval *zparent;
    int ssh2_ret;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "r", &zparent) == FAILURE) {
        return;
    }

    php_stream_from_zval(parent, zparent);
    if (parent->ops != &php_ssh2_channel_stream_ops) {
        php_error_docref(NULL, E_WARNING, "Provided stream is not of type " PHP_SSH2_CHANNEL_STREAM_NAME);
        RETURN_FALSE;
    }

    data = (php_ssh2_channel_data *) parent->abstract;
    if (!data) {
        php_error_docref(NULL, E_WARNING, "Abstract in stream is null");
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = ssh2_get_session(data);

    ssh2_ret = libssh2_channel_send_eof(data->channel);
    if (ssh2_ret < 0) {
        php_error_docref(NULL, E_WARNING, "Couldn't send EOF to channel (Return code %d)", ssh2_ret);
        RETURN_FALSE;
    }

    RETURN_TRUE;
}
/* }}} */

/*
 * Local variables:
 * tab-width: 4
 * c-basic-offset: 4
 * End:
 * vim600: noet sw=4 ts=4 fdm=marker
 * vim<600: noet sw=4 ts=4
 */
