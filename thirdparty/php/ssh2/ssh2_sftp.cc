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

BEGIN_EXTERN_C()
#include "ext/standard/php_filestat.h"
#include "ext/standard/php_string.h"
END_EXTERN_C()

/* *************************
 * Resource Housekeeping *
 ************************* */

void php_ssh2_sftp_dtor(zend_resource *rsrc) {
    php_ssh2_sftp_data *data = (php_ssh2_sftp_data *) rsrc->ptr;

    if (!data) {
        return;
    }

    if (php_ssh2_session_is_open(data->session_rsrc)) {
        // libssh2_sftp_shutdown() does not free the handles that are still open
        ssh2_sftp_handles_release(data->session, data->sftp);
        ssh2_release_call(data->session, [&]() { return libssh2_sftp_shutdown(data->sftp); });
    }

    zend_list_delete(data->session_rsrc);

    efree(data);
}

/* *****************
 * SFTP File Ops *
 ***************** */

unsigned long php_ssh2_parse_fopen_modes(char *openmode) {
    unsigned long flags = 0;

    if (strchr(openmode, 'a')) {
        flags |= LIBSSH2_FXF_WRITE | LIBSSH2_FXF_APPEND | LIBSSH2_FXF_CREAT;
    }

    if (strchr(openmode, 'c')) {
        flags |= LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT;
    }

    if (strchr(openmode, 'w')) {
        flags |= LIBSSH2_FXF_WRITE | LIBSSH2_FXF_TRUNC | LIBSSH2_FXF_CREAT;
    }

    if (strchr(openmode, 'r')) {
        flags |= LIBSSH2_FXF_READ;
    }

    if (strchr(openmode, '+')) {
        flags |= LIBSSH2_FXF_READ | LIBSSH2_FXF_WRITE;
    }

    if (strchr(openmode, 'x')) {
        flags |= LIBSSH2_FXF_WRITE | LIBSSH2_FXF_TRUNC | LIBSSH2_FXF_EXCL | LIBSSH2_FXF_CREAT;
    }

    return flags;
}

static inline int php_ssh2_sftp_attr2ssb(php_stream_statbuf *ssb, LIBSSH2_SFTP_ATTRIBUTES *attrs) {
    memset(ssb, 0, sizeof(php_stream_statbuf));
    if (attrs->flags & LIBSSH2_SFTP_ATTR_SIZE) {
        ssb->sb.st_size = attrs->filesize;
    }

    if (attrs->flags & LIBSSH2_SFTP_ATTR_UIDGID) {
        ssb->sb.st_uid = attrs->uid;
        ssb->sb.st_gid = attrs->gid;
    }
    if (attrs->flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) {
        ssb->sb.st_mode = attrs->permissions;
    }
    if (attrs->flags & LIBSSH2_SFTP_ATTR_ACMODTIME) {
        ssb->sb.st_atime = attrs->atime;
        ssb->sb.st_mtime = attrs->mtime;
    }

    return 0;
}

typedef struct _php_ssh2_sftp_handle_data {
    LIBSSH2_SFTP_HANDLE *handle;
    // The sftp_rsrc resource holds a reference to session_rsrc,
    // so you can store the pointer directly without worrying about its lifetime.
    // In the destructor, the session reference is dropped only after the sftp_rsrc resource has been freed.
    LIBSSH2_SESSION *session;
    LIBSSH2_SFTP *sftp;
    zend_resource *sftp_rsrc;
    bool read_ahead;
} php_ssh2_sftp_handle_data;

static inline bool php_ssh2_sftp_handle_session_is_open(php_ssh2_sftp_handle_data *data) {
    php_ssh2_sftp_data *sftp_data = (php_ssh2_sftp_data *) data->sftp_rsrc->ptr;

    return sftp_data && php_ssh2_session_is_open(sftp_data->session_rsrc);
}

/* {{{ php_ssh2_sftp_stream_write
 */
static ssize_t php_ssh2_sftp_stream_write(php_stream *stream, const char *buf, size_t count) {
    php_ssh2_sftp_handle_data *data = (php_ssh2_sftp_handle_data *) stream->abstract;
    ssize_t bytes_written;

    if (!php_ssh2_sftp_handle_session_is_open(data)) {
        return -1;
    }

    auto session = data->session;
    // libssh2 counts read-ahead requests as data already sent by the next write,
    // so drop them by seeking to the consumed position before writing after a read
    if (data->read_ahead) {
        libssh2_sftp_seek64(data->handle, libssh2_sftp_tell64(data->handle));
        data->read_ahead = false;
    }
    bytes_written = libssh2_sftp_write(data->handle, buf, count);
    if (bytes_written > 0) {
        // PHP's stat cache may hold the file's old size and times
        php_clear_stat_cache(0, NULL, 0);
    }

    return bytes_written;
}
/* }}} */

/* {{{ php_ssh2_sftp_stream_read
 */
static ssize_t php_ssh2_sftp_stream_read(php_stream *stream, char *buf, size_t count) {
    php_ssh2_sftp_handle_data *data = (php_ssh2_sftp_handle_data *) stream->abstract;
    ssize_t bytes_read;

    if (!php_ssh2_sftp_handle_session_is_open(data)) {
        return -1;
    }

    auto session = data->session;
    bytes_read = libssh2_sftp_read(data->handle, buf, count);
    data->read_ahead = true;

    stream->eof = (bytes_read == 0);

    return bytes_read;
}
/* }}} */

/* {{{ php_ssh2_sftp_stream_close
 */
static int php_ssh2_sftp_stream_close(php_stream *stream, int close_handle) {
    php_ssh2_sftp_handle_data *data = (php_ssh2_sftp_handle_data *) stream->abstract;
    int rc = 0;
    unsigned long status = 0;

    if (php_ssh2_sftp_handle_session_is_open(data)) {
        auto session = data->session;
        rc = libssh2_sftp_close(data->handle);
        if (rc == LIBSSH2_ERROR_SFTP_PROTOCOL) {
            status = libssh2_sftp_last_error(data->sftp);
        }
    }

    zend_list_delete(data->sftp_rsrc);
    efree(data);

    // Warn after releasing the handle, so a throwing error handler can't skip the cleanup
    if (rc == LIBSSH2_ERROR_SFTP_PROTOCOL) {
        php_error_docref(NULL, E_WARNING, "SFTP CLOSE rejected (status %lu)", status);
    } else if (rc != 0) {
        php_error_docref(NULL, E_WARNING, "SFTP CLOSE not confirmed (libssh2 error %d)", rc);
    }

    return rc == 0 ? 0 : -1;
}
/* }}} */

/* {{{ php_ssh2_sftp_stream_seek
 */
static int php_ssh2_sftp_stream_seek(php_stream *stream, zend_off_t offset, int whence, zend_off_t *newoffset) {
    php_ssh2_sftp_handle_data *data = (php_ssh2_sftp_handle_data *) stream->abstract;

    if (!php_ssh2_sftp_handle_session_is_open(data)) {
        return -1;
    }

    auto session = data->session;

    switch (whence) {
    case SEEK_END: {
        LIBSSH2_SFTP_ATTRIBUTES attrs;
        if (libssh2_sftp_fstat(data->handle, &attrs)) {
            return -1;
        }
        if ((attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) == 0) {
            return -1;
        }
        // The remote size is 64-bit, so the resulting position may not fit in zend_off_t
        if (attrs.filesize > (libssh2_uint64_t) ZEND_LONG_MAX - (libssh2_uint64_t) offset) {
            return -1;
        }
        offset += attrs.filesize;
        break;
    }
    case SEEK_CUR: {
        zend_off_t current_offset = libssh2_sftp_tell(data->handle);

        if (current_offset < 0) {
            return -1;
        }

        offset += current_offset;
        break;
    }
    case SEEK_SET:
        break;
    default:
        return -1;
    }

    if (offset < 0) {
        return -1;
    }

    libssh2_sftp_seek(data->handle, offset);

    if (newoffset) {
        *newoffset = offset;
    }

    return 0;
}
/* }}} */

/* {{{ php_ssh2_sftp_stream_fstat
 */
static int php_ssh2_sftp_stream_fstat(php_stream *stream, php_stream_statbuf *ssb) {
    php_ssh2_sftp_handle_data *data = (php_ssh2_sftp_handle_data *) stream->abstract;
    LIBSSH2_SFTP_ATTRIBUTES attrs;

    if (!php_ssh2_sftp_handle_session_is_open(data)) {
        return -1;
    }

    auto session = data->session;

    if (libssh2_sftp_fstat(data->handle, &attrs)) {
        return -1;
    }

    return php_ssh2_sftp_attr2ssb(ssb, &attrs);
}
/* }}} */

/* {{{ php_ssh2_sftp_stream_set_option
 */
static int php_ssh2_sftp_stream_set_option(php_stream *stream, int option, int value, void *ptrparam) {
    php_ssh2_sftp_handle_data *data = (php_ssh2_sftp_handle_data *) stream->abstract;

    if (option != PHP_STREAM_OPTION_SYNC_API) {
        return PHP_STREAM_OPTION_RETURN_NOTIMPL;
    }

    switch (value) {
    case PHP_STREAM_SYNC_SUPPORTED:
        return PHP_STREAM_OPTION_RETURN_OK;
    case PHP_STREAM_SYNC_FSYNC:
    case PHP_STREAM_SYNC_FDSYNC: {
        if (!php_ssh2_sftp_handle_session_is_open(data)) {
            return PHP_STREAM_OPTION_RETURN_ERR;
        }

        auto session = data->session;
        // fsync@openssh.com flushes data and metadata, which also covers fdatasync()
        return libssh2_sftp_fsync(data->handle) == 0 ? PHP_STREAM_OPTION_RETURN_OK : PHP_STREAM_OPTION_RETURN_ERR;
    }
    default:
        return PHP_STREAM_OPTION_RETURN_ERR;
    }
}
/* }}} */

static php_stream_ops php_ssh2_sftp_stream_ops = {
    php_ssh2_sftp_stream_write,
    php_ssh2_sftp_stream_read,
    php_ssh2_sftp_stream_close,
    NULL, /* flush */
    PHP_SSH2_SFTP_STREAM_NAME,
    php_ssh2_sftp_stream_seek,
    NULL, /* cast */
    php_ssh2_sftp_stream_fstat,
    php_ssh2_sftp_stream_set_option,
};

/* {{{ php_ssh2_sftp_stream_opener
 */

static php_stream *php_ssh2_sftp_stream_opener(php_stream_wrapper *wrapper,
                                               const char *filename,
                                               const char *mode,
                                               int options,
                                               zend_string **opened_path,
                                               php_stream_context *context STREAMS_DC) {
    php_ssh2_sftp_handle_data *data;
    LIBSSH2_SESSION *session = NULL;
    LIBSSH2_SFTP *sftp = NULL;
    LIBSSH2_SFTP_HANDLE *handle;
    php_stream *stream;
    zend_resource *rsrc = NULL, *sftp_rsrc = NULL;
    php_url *resource;
    unsigned long flags;
    long perms = 0644;
    zval *tmpzval;

    flags = php_ssh2_parse_fopen_modes((char *) mode);
    if ((flags & LIBSSH2_FXF_CREAT) && context &&
        (tmpzval = php_stream_context_get_option(context, "ssh2", "create_mode")) != NULL) {
        if (Z_TYPE_P(tmpzval) != IS_LONG || Z_LVAL_P(tmpzval) < 0 || Z_LVAL_P(tmpzval) > 07777) {
            php_error_docref(NULL, E_WARNING, "The create_mode context option must be an integer from 0 to 07777");
            return NULL;
        }
        perms = Z_LVAL_P(tmpzval);
    }

    resource = php_ssh2_fopen_wraper_parse_path(filename, "sftp", context, &session, &rsrc, &sftp, &sftp_rsrc);
    if (!resource || !session || !sftp || !sftp_rsrc) {
        return NULL;
    }

    handle = libssh2_sftp_open(sftp, ZSTR_VAL(resource->path), flags, perms);
    if (!handle) {
        php_error_docref(NULL, E_WARNING, "Unable to open %s on remote host", filename);
        php_url_free(resource);
        zend_list_delete(sftp_rsrc);
        return NULL;
    }
    if (flags & LIBSSH2_FXF_TRUNC) {
        php_clear_stat_cache(0, NULL, 0);
    }
    ssh2_sftp_handle_track(session, handle, sftp);

    data = (php_ssh2_sftp_handle_data *) emalloc(sizeof(php_ssh2_sftp_handle_data));
    data->handle = handle;
    data->session = session;
    data->sftp = sftp;
    data->sftp_rsrc = sftp_rsrc;
    data->read_ahead = false;

    stream = php_stream_alloc(&php_ssh2_sftp_stream_ops, data, 0, mode);
    if (!stream) {
        libssh2_sftp_close(handle);
        zend_list_delete(sftp_rsrc);
        efree(data);
    }
    php_url_free(resource);

    return stream;
}
/* }}} */

/* **********************
 * SFTP Directory Ops *
 ********************** */

/* {{{ php_ssh2_sftp_dirstream_read
 */
static ssize_t php_ssh2_sftp_dirstream_read(php_stream *stream, char *buf, size_t count) {
    php_ssh2_sftp_handle_data *data = (php_ssh2_sftp_handle_data *) stream->abstract;
    php_stream_dirent *ent = (php_stream_dirent *) buf;

    // readdir() uses false for both errors and completion, so every branch must own EOF.
    if (!php_ssh2_sftp_handle_session_is_open(data)) {
        stream->eof = 0;
        return -1;
    }

    auto session = data->session;
    int bytesread = libssh2_sftp_readdir(data->handle, ent->d_name, sizeof(ent->d_name) - 1, NULL);

    if (bytesread < 0) {
        stream->eof = 0;
        return bytesread;
    }

    if (bytesread == 0) {
        stream->eof = 1;
        return 0;
    }

    stream->eof = 0;
    ent->d_name[bytesread] = 0;

    zend_string *basename = php_basename(ent->d_name, bytesread, NULL, 0);
    if (!basename) {
        return 0;
    }

    bytesread = MIN(sizeof(ent->d_name) - 1, basename->len);
    memcpy(ent->d_name, basename->val, bytesread);
    ent->d_name[bytesread] = 0;
    zend_string_release(basename);

    return sizeof(php_stream_dirent);
}
/* }}} */

/* {{{ php_ssh2_sftp_dirstream_close
 */
static int php_ssh2_sftp_dirstream_close(php_stream *stream, int close_handle) {
    php_ssh2_sftp_handle_data *data = (php_ssh2_sftp_handle_data *) stream->abstract;

    if (php_ssh2_sftp_handle_session_is_open(data)) {
        auto session = data->session;
        libssh2_sftp_close(data->handle);
    }

    zend_list_delete(data->sftp_rsrc);
    efree(data);

    return 0;
}
/* }}} */

static php_stream_ops php_ssh2_sftp_dirstream_ops = {
    NULL, /* write */
    php_ssh2_sftp_dirstream_read,
    php_ssh2_sftp_dirstream_close,
    NULL, /* flush */
    PHP_SSH2_SFTP_DIRSTREAM_NAME,
    NULL, /* seek */
    NULL, /* cast */
    NULL, /* fstat */
    NULL, /* set_option */
};

/* {{{ php_ssh2_sftp_dirstream_opener
 */
static php_stream *php_ssh2_sftp_dirstream_opener(php_stream_wrapper *wrapper,
                                                  const char *filename,
                                                  const char *mode,
                                                  int options,
                                                  zend_string **opened_path,
                                                  php_stream_context *context STREAMS_DC) {
    php_ssh2_sftp_handle_data *data;
    LIBSSH2_SESSION *session = NULL;
    LIBSSH2_SFTP *sftp = NULL;
    LIBSSH2_SFTP_HANDLE *handle;
    php_stream *stream;
    zend_resource *rsrc = NULL, *sftp_rsrc = NULL;
    php_url *resource;

    resource = php_ssh2_fopen_wraper_parse_path(filename, "sftp", context, &session, &rsrc, &sftp, &sftp_rsrc);
    if (!resource || !session || !sftp || !sftp_rsrc) {
        return NULL;
    }

    handle = libssh2_sftp_opendir(sftp, ZSTR_VAL(resource->path));
    if (!handle) {
        php_error_docref(NULL, E_WARNING, "Unable to open %s on remote host", filename);
        php_url_free(resource);
        zend_list_delete(sftp_rsrc);
        return NULL;
    }
    ssh2_sftp_handle_track(session, handle, sftp);

    data = (php_ssh2_sftp_handle_data *) emalloc(sizeof(php_ssh2_sftp_handle_data));
    data->handle = handle;
    data->session = session;
    data->sftp = sftp;
    data->sftp_rsrc = sftp_rsrc;

    stream = php_stream_alloc(&php_ssh2_sftp_dirstream_ops, data, 0, mode);
    if (!stream) {
        libssh2_sftp_close(handle);
        zend_list_delete(sftp_rsrc);
        efree(data);
    }
    php_url_free(resource);

    return stream;
}
/* }}} */

/* ****************
 * SFTP Wrapper *
 **************** */

/* {{{ php_ssh2_sftp_urlstat
 */
static int php_ssh2_sftp_urlstat(
    php_stream_wrapper *wrapper, const char *url, int flags, php_stream_statbuf *ssb, php_stream_context *context) {
    LIBSSH2_SFTP_ATTRIBUTES attrs;
    LIBSSH2_SESSION *session = NULL;
    LIBSSH2_SFTP *sftp = NULL;
    zend_resource *rsrc = NULL, *sftp_rsrc = NULL;
    php_url *resource;

    resource = php_ssh2_fopen_wraper_parse_path(url, "sftp", context, &session, &rsrc, &sftp, &sftp_rsrc);
    if (!resource || !session || !sftp || !resource->path) {
        return -1;
    }

    int result = libssh2_sftp_stat_ex(sftp,
                                      ZSTR_VAL(resource->path),
                                      ZSTR_LEN(resource->path),
                                      (flags & PHP_STREAM_URL_STAT_LINK) ? LIBSSH2_SFTP_LSTAT : LIBSSH2_SFTP_STAT,
                                      &attrs);

    php_url_free(resource);
    zend_list_delete(sftp_rsrc);

    if (result) {
        return -1;
    }

    return php_ssh2_sftp_attr2ssb(ssb, &attrs);
}
/* }}} */

/* {{{ php_ssh2_sftp_unlink
 */
static int php_ssh2_sftp_unlink(php_stream_wrapper *wrapper,
                                const char *url,
                                int options,
                                php_stream_context *context) {
    LIBSSH2_SESSION *session = NULL;
    LIBSSH2_SFTP *sftp = NULL;
    zend_resource *rsrc = NULL, *sftp_rsrc = NULL;
    php_url *resource;
    int result;

    resource = php_ssh2_fopen_wraper_parse_path(url, "sftp", context, &session, &rsrc, &sftp, &sftp_rsrc);
    if (!resource || !session || !sftp || !resource->path) {
        if (resource) {
            php_url_free(resource);
        }
        return 0;
    }

    result = libssh2_sftp_unlink(sftp, ZSTR_VAL(resource->path));
    php_url_free(resource);
    zend_list_delete(sftp_rsrc);
    if (result == 0) {
        php_clear_stat_cache(0, NULL, 0);
    }

    /* libssh2 uses 0 for success and the streams API uses 0 for failure, so invert */
    return (result == 0) ? -1 : 0;
}
/* }}} */

/* {{{ php_ssh2_sftp_rename
 */
static int php_ssh2_sftp_rename(
    php_stream_wrapper *wrapper, const char *url_from, const char *url_to, int options, php_stream_context *context) {
    LIBSSH2_SESSION *session = NULL;
    LIBSSH2_SFTP *sftp = NULL;
    zend_resource *rsrc = NULL, *sftp_rsrc = NULL;
    php_url *resource, *resource_to;
    zend_long resource_id;
    int result;

    if (strncmp(url_from, "ssh2.sftp://", sizeof("ssh2.sftp://") - 1) ||
        strncmp(url_to, "ssh2.sftp://", sizeof("ssh2.sftp://") - 1)) {
        return 0;
    }

    resource_to = php_ssh2_parse_url(url_to);
    if (!resource_to) {
        return 0;
    }

    resource = php_ssh2_fopen_wraper_parse_path(url_from, "sftp", context, &session, &rsrc, &sftp, &sftp_rsrc);
    if (!resource || !session || !sftp || !resource->path) {
        if (resource) {
            php_url_free(resource);
        }
        php_url_free(resource_to);
        return 0;
    }

    // The rename always runs on the source's session, so the destination must not name another endpoint.
    // A resource ID destination must name the source's SSH session or an SFTP handle on it.
    // A host name destination must match the source's host name and port when the source is not a resource ID.
    bool same_session = true;
    if (resource_to->host) {
        if (is_numeric_string(ZSTR_VAL(resource_to->host), ZSTR_LEN(resource_to->host), &resource_id, NULL, 0) ==
            IS_LONG) {
            if (resource_id != rsrc->handle) {
                zval *zresource = zend_hash_index_find(&EG(regular_list), resource_id);
                php_ssh2_sftp_data *sftp_data =
                    zresource ? (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zresource), NULL, le_ssh2_sftp)
                              : NULL;
                same_session = sftp_data && sftp_data->session_rsrc == rsrc;
            }
        } else if (resource->host &&
                   is_numeric_string(ZSTR_VAL(resource->host), ZSTR_LEN(resource->host), &resource_id, NULL, 0) !=
                       IS_LONG) {
            same_session = zend_string_equals_ci(resource->host, resource_to->host) &&
                           (resource_to->port ? resource_to->port : 22) == (resource->port ? resource->port : 22);
        }
    }
    if (!same_session) {
        php_error_docref(NULL, E_WARNING, "Cannot rename to a different SSH connection");
    }

    if (same_session) {
        result = libssh2_sftp_rename(sftp, ZSTR_VAL(resource->path), ZSTR_VAL(resource_to->path));
    } else {
        result = -1;
    }
    php_url_free(resource);
    php_url_free(resource_to);
    zend_list_delete(sftp_rsrc);
    if (result == 0) {
        php_clear_stat_cache(0, NULL, 0);
    }

    /* libssh2 uses 0 for success and the streams API uses 0 for failure, so invert */
    return (result == 0) ? -1 : 0;
}
/* }}} */

/* {{{ php_ssh2_sftp_mkdir
 */
static int php_ssh2_sftp_mkdir(
    php_stream_wrapper *wrapper, const char *url, int mode, int options, php_stream_context *context) {
    LIBSSH2_SESSION *session = NULL;
    LIBSSH2_SFTP *sftp = NULL;
    zend_resource *rsrc = NULL, *sftp_rsrc = NULL;
    php_url *resource;
    int result;

    resource = php_ssh2_fopen_wraper_parse_path(url, "sftp", context, &session, &rsrc, &sftp, &sftp_rsrc);
    if (!resource || !session || !sftp || !resource->path) {
        if (resource) {
            php_url_free(resource);
        }
        return 0;
    }

    if (options & PHP_STREAM_MKDIR_RECURSIVE) {
        /* Just attempt to make every directory, some will fail, but we only care about the last success/failure */
        char *p = ZSTR_VAL(resource->path);
        while ((p = strchr(p + 1, '/'))) {
            libssh2_sftp_mkdir_ex(sftp, ZSTR_VAL(resource->path), p - ZSTR_VAL(resource->path), mode);
            if (!php_ssh2_session_is_open(rsrc)) {
                php_url_free(resource);
                zend_list_delete(sftp_rsrc);
                return 0;
            }
        }
    }

    result = libssh2_sftp_mkdir(sftp, ZSTR_VAL(resource->path), mode);
    php_url_free(resource);
    zend_list_delete(sftp_rsrc);

    /* libssh2 uses 0 for success and the streams API uses 0 for failure, so invert */
    return (result == 0) ? -1 : 0;
}
/* }}} */

/* {{{ php_ssh2_sftp_rmdir
 */
static int php_ssh2_sftp_rmdir(php_stream_wrapper *wrapper, const char *url, int options, php_stream_context *context) {
    LIBSSH2_SESSION *session = NULL;
    LIBSSH2_SFTP *sftp = NULL;
    zend_resource *rsrc = NULL, *sftp_rsrc = NULL;
    php_url *resource;
    int result;

    resource = php_ssh2_fopen_wraper_parse_path(url, "sftp", context, &session, &rsrc, &sftp, &sftp_rsrc);
    if (!resource || !session || !sftp || !resource->path) {
        if (resource) {
            php_url_free(resource);
        }
        return 0;
    }

    result = libssh2_sftp_rmdir(sftp, ZSTR_VAL(resource->path));
    php_url_free(resource);
    zend_list_delete(sftp_rsrc);
    if (result == 0) {
        php_clear_stat_cache(0, NULL, 0);
    }

    /* libssh2 uses 0 for success and the streams API uses 0 for failure, so invert */
    return (result == 0) ? -1 : 0;
}
/* }}} */

/* {{{ php_ssh2_sftp_metadata
 */
static int php_ssh2_sftp_metadata(
    php_stream_wrapper *wrapper, const char *url, int option, void *value, php_stream_context *context) {
    LIBSSH2_SESSION *session = NULL;
    LIBSSH2_SFTP *sftp = NULL;
    LIBSSH2_SFTP_HANDLE *handle;
    LIBSSH2_SFTP_ATTRIBUTES attrs;
    zend_resource *rsrc = NULL, *sftp_rsrc = NULL;
    php_url *resource;
    int result;

    switch (option) {
    case PHP_STREAM_META_TOUCH: {
        struct utimbuf *newtime = (struct utimbuf *) value;
        const auto atime = newtime ? newtime->actime : time(NULL);
        const auto mtime = newtime ? newtime->modtime : atime;
        // SFTP v3 serializes both times as unsigned 32-bit seconds.
        if (static_cast<uint64_t>(atime) > UINT32_MAX || static_cast<uint64_t>(mtime) > UINT32_MAX) {
            return 0;
        }
        attrs.flags = LIBSSH2_SFTP_ATTR_ACMODTIME;
        // SFTP v3 can't ask the server to use its current time
        attrs.atime = atime;
        attrs.mtime = mtime;
        break;
    }
    case PHP_STREAM_META_OWNER:
        attrs.flags = LIBSSH2_SFTP_ATTR_UIDGID;
        attrs.uid = *(zend_long *) value;
        // -1 leaves the ID unchanged, as with chown(2)
        attrs.gid = (unsigned long) -1;
        break;
    case PHP_STREAM_META_GROUP:
        attrs.flags = LIBSSH2_SFTP_ATTR_UIDGID;
        attrs.uid = (unsigned long) -1;
        attrs.gid = *(zend_long *) value;
        break;
    case PHP_STREAM_META_ACCESS:
        attrs.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS;
        attrs.permissions = *(zend_long *) value;
        break;
    default:
        // SFTP v3 only carries numeric user and group IDs
        return 0;
    }

    resource = php_ssh2_fopen_wraper_parse_path(url, "sftp", context, &session, &rsrc, &sftp, &sftp_rsrc);
    if (!resource || !session || !sftp || !resource->path) {
        if (resource) {
            php_url_free(resource);
        }
        return 0;
    }

    result = libssh2_sftp_setstat(sftp, ZSTR_VAL(resource->path), &attrs);
    // touch() creates a missing file
    if (option == PHP_STREAM_META_TOUCH && result == LIBSSH2_ERROR_SFTP_PROTOCOL &&
        libssh2_sftp_last_error(sftp) == LIBSSH2_FX_NO_SUCH_FILE) {
        handle = libssh2_sftp_open(sftp, ZSTR_VAL(resource->path), LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT, 0644);
        if (handle) {
            ssh2_sftp_handle_track(session, handle, sftp);
            if (libssh2_sftp_close(handle) == 0) {
                result = libssh2_sftp_setstat(sftp, ZSTR_VAL(resource->path), &attrs);
            }
        }
    }
    php_url_free(resource);
    zend_list_delete(sftp_rsrc);

    if (result != 0) {
        return 0;
    }
    php_clear_stat_cache(0, NULL, 0);
    return 1;
}
/* }}} */

static php_stream_wrapper_ops php_ssh2_sftp_wrapper_ops = {
    php_ssh2_sftp_stream_opener,
    NULL, /* close */
    NULL, /* stat */
    php_ssh2_sftp_urlstat,
    php_ssh2_sftp_dirstream_opener,
    PHP_SSH2_SFTP_WRAPPER_NAME,
    php_ssh2_sftp_unlink,
    php_ssh2_sftp_rename,
    php_ssh2_sftp_mkdir,
    php_ssh2_sftp_rmdir,
    php_ssh2_sftp_metadata,
};

php_stream_wrapper php_ssh2_sftp_wrapper = {
    &php_ssh2_sftp_wrapper_ops,
    NULL,
    1,
};

/* *****************
 * Userspace API *
 ***************** */

/* {{{ proto resource ssh2_sftp(resource session)
 * Request the SFTP subsystem from an already connected SSH2 server
 */
PHP_FUNCTION(ssh2_sftp) {
    LIBSSH2_SESSION *session;
    LIBSSH2_SFTP *sftp;
    php_ssh2_sftp_data *data;
    zval *zsession;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "r", &zsession) == FAILURE) {
        return;
    }

    if ((session = (LIBSSH2_SESSION *) zend_fetch_resource(
             Z_RES_P(zsession), PHP_SSH2_SESSION_RES_NAME, le_ssh2_session)) == NULL) {
        RETURN_FALSE;
    }

    sftp = libssh2_sftp_init(session);
    if (!sftp) {
        if (php_ssh2_session_is_open(Z_RES_P(zsession))) {
            char *sess_err;
            libssh2_session_last_error(session, &sess_err, NULL, 0);
            php_error_docref(NULL, E_WARNING, "Unable to startup SFTP subsystem: %s", sess_err);
        } else {
            php_error_docref(NULL, E_WARNING, "Unable to startup SFTP subsystem");
        }
        RETURN_FALSE;
    }

    data = (php_ssh2_sftp_data *) emalloc(sizeof(php_ssh2_sftp_data));
    data->session = session;
    data->sftp = sftp;
    data->session_rsrc = Z_RES_P(zsession);
    Z_ADDREF_P(zsession);

    RETURN_RES(zend_register_resource(data, le_ssh2_sftp));
}
/* }}} */

/* Much of the stuff below can be done via wrapper ops as of PHP5, but is included here for PHP 4.3 users */

/* {{{ proto bool ssh2_sftp_rename(resource sftp, string from, string to)
 */
PHP_FUNCTION(ssh2_sftp_rename) {
    php_ssh2_sftp_data *data;
    zval *zsftp;
    zend_string *src, *dst;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rSS", &zsftp, &src, &dst) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zsftp), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp)) ==
        NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;

    if (libssh2_sftp_rename_ex(
            data->sftp,
            src->val,
            src->len,
            dst->val,
            dst->len,
            LIBSSH2_SFTP_RENAME_OVERWRITE | LIBSSH2_SFTP_RENAME_ATOMIC | LIBSSH2_SFTP_RENAME_NATIVE)) {
        RETURN_FALSE;
    }
    php_clear_stat_cache(0, NULL, 0);
    RETURN_TRUE;
}
/* }}} */

#ifdef PHP_SSH2_SFTP_POSIX_RENAME
/* {{{ proto bool ssh2_sftp_posix_rename(resource sftp, string from, string to)
 */
PHP_FUNCTION(ssh2_sftp_posix_rename) {
    php_ssh2_sftp_data *data;
    zval *zsftp;
    zend_string *src, *dst;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rSS", &zsftp, &src, &dst) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zsftp), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp)) ==
        NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;

    // A server without the extension makes libssh2 return a positive LIBSSH2_FX_OP_UNSUPPORTED
    if (libssh2_sftp_posix_rename_ex(data->sftp, src->val, src->len, dst->val, dst->len) != 0) {
        RETURN_FALSE;
    }
    php_clear_stat_cache(0, NULL, 0);
    RETURN_TRUE;
}
/* }}} */
#endif

/* {{{ proto bool ssh2_sftp_unlink(resource sftp, string filename)
 */
PHP_FUNCTION(ssh2_sftp_unlink) {
    php_ssh2_sftp_data *data;
    zval *zsftp;
    zend_string *filename;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rS", &zsftp, &filename) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zsftp), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp)) ==
        NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;
    if (libssh2_sftp_unlink_ex(data->sftp, filename->val, filename->len)) {
        RETURN_FALSE;
    }
    php_clear_stat_cache(0, NULL, 0);
    RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool ssh2_sftp_mkdir(resource sftp, string dirname[, int mode[, int recursive]])
 */
PHP_FUNCTION(ssh2_sftp_mkdir) {
    php_ssh2_sftp_data *data;
    zval *zsftp;
    zend_string *dirname;
    zend_long mode = 0777;
    zend_bool recursive = 0;
    const char *p;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rS|lb", &zsftp, &dirname, &mode, &recursive) == FAILURE) {
        return;
    }

    if (!dirname) {
        RETURN_FALSE;
    }

    if ((data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zsftp), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp)) ==
        NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;

    if (recursive) {
        /* Just attempt to make every directory, some will fail, but we only care about the last success/failure */
        p = dirname->val;
        while ((p = strchr(p + 1, '/'))) {
            if ((p - dirname->val) + 1 == (long) dirname->len) {
                break;
            }
            libssh2_sftp_mkdir_ex(data->sftp, dirname->val, p - dirname->val, mode);
            if (!php_ssh2_session_is_open(data->session_rsrc)) {
                RETURN_FALSE;
            }
        }
    }

    RETURN_BOOL(!libssh2_sftp_mkdir_ex(data->sftp, dirname->val, dirname->len, mode));
}
/* }}} */

/* {{{ proto bool ssh2_sftp_rmdir(resource sftp, string dirname)
 */
PHP_FUNCTION(ssh2_sftp_rmdir) {
    php_ssh2_sftp_data *data;
    zval *zsftp;
    zend_string *dirname;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rS", &zsftp, &dirname) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zsftp), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp)) ==
        NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;
    if (libssh2_sftp_rmdir_ex(data->sftp, dirname->val, dirname->len)) {
        RETURN_FALSE;
    }
    php_clear_stat_cache(0, NULL, 0);
    RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool ssh2_sftp_chmod(resource sftp, string filename, int mode)
 */
PHP_FUNCTION(ssh2_sftp_chmod) {
    php_ssh2_sftp_data *data;
    zval *zsftp;
    zend_string *filename;
    zend_long mode;
    LIBSSH2_SFTP_ATTRIBUTES attrs;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rSl", &zsftp, &filename, &mode) == FAILURE) {
        return;
    }

    if (ZSTR_LEN(filename) < 1) {
        RETURN_FALSE;
    }

    if ((data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zsftp), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp)) ==
        NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    attrs.permissions = mode;
    attrs.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS;

    auto session = data->session;

    if (libssh2_sftp_stat_ex(data->sftp, filename->val, filename->len, LIBSSH2_SFTP_SETSTAT, &attrs)) {
        RETURN_FALSE;
    }
    php_clear_stat_cache(0, NULL, 0);
    RETURN_TRUE;
}
/* }}} */

static void php_ssh2_sftp_attr2array(zval *zarray, LIBSSH2_SFTP_ATTRIBUTES *attrs) {
    array_init(zarray);

    if (attrs->flags & LIBSSH2_SFTP_ATTR_SIZE) {
        add_index_long(zarray, 7, attrs->filesize);
        add_assoc_long(zarray, "size", attrs->filesize);
    }
    if (attrs->flags & LIBSSH2_SFTP_ATTR_UIDGID) {
        add_index_long(zarray, 4, attrs->uid);
        add_assoc_long(zarray, "uid", attrs->uid);

        add_index_long(zarray, 5, attrs->gid);
        add_assoc_long(zarray, "gid", attrs->gid);
    }
    if (attrs->flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) {
        add_index_long(zarray, 2, attrs->permissions);
        add_assoc_long(zarray, "mode", attrs->permissions);
    }
    if (attrs->flags & LIBSSH2_SFTP_ATTR_ACMODTIME) {
        add_index_long(zarray, 8, attrs->atime);
        add_assoc_long(zarray, "atime", attrs->atime);

        add_index_long(zarray, 9, attrs->mtime);
        add_assoc_long(zarray, "mtime", attrs->mtime);
    }
}

/* {{{ php_ssh2_sftp_stat_func
 * In PHP4.3 this is the only way to request stat into, in PHP >= 5 you can use the fopen wrapper approach
 * Both methods will return identical structures
 * (well, the other one will include other values set to 0 but they don't count)
 */
static void php_ssh2_sftp_stat_func(INTERNAL_FUNCTION_PARAMETERS, int stat_type) {
    php_ssh2_sftp_data *data;
    LIBSSH2_SFTP_ATTRIBUTES attrs;
    zval *zsftp;
    zend_string *path;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rS", &zsftp, &path) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zsftp), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp)) ==
        NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;

    if (libssh2_sftp_stat_ex(data->sftp, path->val, path->len, stat_type, &attrs)) {
        php_error_docref(NULL, E_WARNING, "Failed to stat remote file");
        RETURN_FALSE;
    }

    php_ssh2_sftp_attr2array(return_value, &attrs);
}
/* }}} */

/* {{{ proto array ssh2_sftp_stat(resource sftp, string path)
 */
PHP_FUNCTION(ssh2_sftp_stat) {
    php_ssh2_sftp_stat_func(INTERNAL_FUNCTION_PARAM_PASSTHRU, LIBSSH2_SFTP_STAT);
}
/* }}} */

/* {{{ proto array ssh2_sftp_lstat(resource sftp, string path)
 */
PHP_FUNCTION(ssh2_sftp_lstat) {
    php_ssh2_sftp_stat_func(INTERNAL_FUNCTION_PARAM_PASSTHRU, LIBSSH2_SFTP_LSTAT);
}
/* }}} */

/* {{{ proto array ssh2_sftp_scandir(resource sftp, string dirname)
 */
PHP_FUNCTION(ssh2_sftp_scandir) {
    php_ssh2_sftp_data *data;
    LIBSSH2_SFTP_HANDLE *handle;
    LIBSSH2_SFTP_ATTRIBUTES attrs;
    zval *zsftp, entry;
    zend_string *dirname;
    char name[MAXPATHLEN];
    int length;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rP", &zsftp, &dirname) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zsftp), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp)) ==
        NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;
    auto sftp = data->sftp;

    handle = libssh2_sftp_opendir(sftp, ZSTR_VAL(dirname));
    if (!handle) {
        php_error_docref(NULL, E_WARNING, "Failed to read remote directory");
        RETURN_FALSE;
    }
    ssh2_sftp_handle_track(session, handle, sftp);

    array_init(return_value);
    while ((length = libssh2_sftp_readdir(handle, name, sizeof(name), &attrs)) > 0) {
        php_ssh2_sftp_attr2array(&entry, &attrs);
        add_assoc_zval_ex(return_value, name, length, &entry);
    }

    if (php_ssh2_session_is_open(data->session_rsrc)) {
        libssh2_sftp_close(handle);
    }

    if (length < 0) {
        zval_ptr_dtor(return_value);
        php_error_docref(NULL, E_WARNING, "Failed to read remote directory");
        RETURN_FALSE;
    }
}
/* }}} */

/* {{{ proto bool ssh2_sftp_symlink(resource sftp, string target, string link)
 */
PHP_FUNCTION(ssh2_sftp_symlink) {
    php_ssh2_sftp_data *data;
    zval *zsftp;
    zend_string *targ, *link;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rSS", &zsftp, &targ, &link) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zsftp), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp)) ==
        NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;
    RETURN_BOOL(!libssh2_sftp_symlink_ex(data->sftp, targ->val, targ->len, link->val, link->len, LIBSSH2_SFTP_SYMLINK));
}
/* }}} */

/* {{{ proto string ssh2_sftp_readlink(resource sftp, string link)
 */
PHP_FUNCTION(ssh2_sftp_readlink) {
    php_ssh2_sftp_data *data;
    zval *zsftp;
    zend_string *link;
    int targ_len = 0;
    char targ[8192];

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rS", &zsftp, &link) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zsftp), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp)) ==
        NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;

    if ((targ_len = libssh2_sftp_symlink_ex(data->sftp, link->val, link->len, targ, 8192, LIBSSH2_SFTP_READLINK)) < 0) {
        php_error_docref(NULL, E_WARNING, "Unable to read link '%s'", ZSTR_VAL(link));
        RETURN_FALSE;
    }

    RETURN_STRINGL(targ, targ_len);
}
/* }}} */

/* {{{ proto string ssh2_sftp_realpath(resource sftp, string filename)
 */
PHP_FUNCTION(ssh2_sftp_realpath) {
    php_ssh2_sftp_data *data;
    zval *zsftp;
    zend_string *link;
    int targ_len = 0;
    char targ[8192];

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rS", &zsftp, &link) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_sftp_data *) zend_fetch_resource(Z_RES_P(zsftp), PHP_SSH2_SFTP_RES_NAME, le_ssh2_sftp)) ==
        NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;

    if ((targ_len = libssh2_sftp_symlink_ex(data->sftp, link->val, link->len, targ, 8192, LIBSSH2_SFTP_REALPATH)) < 0) {
        php_error_docref(NULL, E_WARNING, "Unable to resolve realpath for '%s'", link->val);
        RETURN_FALSE;
    }

    RETURN_STRINGL(targ, targ_len);
}
/* }}} */

/*
 * Local variables:
 * tab-width: 4
 * c-basic-offset: 4
 * indent-tabs-mode: t
 * End:
 */
