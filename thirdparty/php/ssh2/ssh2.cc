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

#include "ext/standard/info.h"
#include "ext/standard/file.h"

#include "main/php_network.h"

/* Internal Constants */
#ifndef SHA_DIGEST_LENGTH
#define SHA_DIGEST_LENGTH 20
#endif

#ifndef MD5_DIGEST_LENGTH
#define MD5_DIGEST_LENGTH 16
#endif

#ifndef SHA256_DIGEST_LENGTH
#define SHA256_DIGEST_LENGTH 32
#endif

/* True global resources - no need for thread safety here */
int le_ssh2_session;
int le_ssh2_listener;
int le_ssh2_sftp;
int le_ssh2_pkey_subsys;

/* *************
 * Callbacks *
 ************* */

/* {{{ php_ssh2_alloc_cb
 * Use system malloc to avoid allocator mismatch: libssh2 1.11.1
 * _libssh2_ecdsa_sign() allocates via LIBSSH2_ALLOC but frees via
 * OPENSSL_clear_free, crashing when emalloc is the registered allocator.
 * https://github.com/libssh2/libssh2/issues/1828
 */
static LIBSSH2_ALLOC_FUNC(php_ssh2_alloc_cb) {
    return malloc(count);
}
/* }}} */

/* {{{ php_ssh2_free_cb */
static LIBSSH2_FREE_FUNC(php_ssh2_free_cb) {
    free(ptr);
}
/* }}} */

/* {{{ php_ssh2_realloc_cb */
static LIBSSH2_REALLOC_FUNC(php_ssh2_realloc_cb) {
    return realloc(ptr, count);
}
/* }}} */

static void php_ssh2_callback_free(zval *callback) {
    if (callback) {
        zval_ptr_dtor(callback);
        efree(callback);
    }
}

static void php_ssh2_session_data_free(php_ssh2_session_data *data) {
    php_ssh2_callback_free(data->ignore_cb);
    php_ssh2_callback_free(data->debug_cb);
    php_ssh2_callback_free(data->macerror_cb);
    php_ssh2_callback_free(data->disconnect_cb);
    // close() cancels bound coroutines so they stop retrying libssh2 calls against freed resources.
    // Cancellation resumes synchronously; if no binding remains afterwards, deletion is safe. A
    // remaining binding cannot resume, so close its descriptor while retaining the socket object.
    if (data->socket->close() || !data->socket->has_bound()) {
        delete data->socket;
    } else {
        sw_close_socket(data->socket->move_fd());
    }
    efree(data);
}

/* {{{ php_ssh2_debug_cb
 * Debug packets
 */
LIBSSH2_DEBUG_FUNC(php_ssh2_debug_cb) {
    php_ssh2_session_data *data;
    zval args[3];

    if (!abstract || !*abstract) {
        return;
    }
    data = (php_ssh2_session_data *) *abstract;
    if (!data->debug_cb) {
        return;
    }

    ZVAL_STRINGL(&args[0], message, message_len);
    ZVAL_STRINGL(&args[1], language, language_len);
    ZVAL_LONG(&args[2], always_display);

    zval retval;
    if (FAILURE == call_user_function(NULL, NULL, data->debug_cb, &retval, 3, args)) {
        php_error_docref(NULL, E_WARNING, "Failure calling debug callback");
    }

    if (!Z_ISUNDEF(retval)) {
        zval_ptr_dtor(&retval);
    }
}
/* }}} */

/* {{{ php_ssh2_ignore_cb
 * Ignore packets
 */
LIBSSH2_IGNORE_FUNC(php_ssh2_ignore_cb) {
    php_ssh2_session_data *data;
    zval zretval;
    zval args[1];

    if (!abstract || !*abstract) {
        return;
    }
    data = (php_ssh2_session_data *) *abstract;
    if (!data->ignore_cb) {
        return;
    }

    ZVAL_STRINGL(&args[0], message, message_len);

    if (FAILURE == call_user_function(NULL, NULL, data->ignore_cb, &zretval, 1, args)) {
        php_error_docref(NULL, E_WARNING, "Failure calling ignore callback");
    }
    if (Z_TYPE_P(&zretval) != IS_UNDEF) {
        zval_ptr_dtor(&zretval);
    }
}
/* }}} */

/* {{{ php_ssh2_macerror_cb
 * Called when a MAC error occurs, offers the chance to ignore
 * WHY ARE YOU IGNORING MAC ERRORS??????
 */
LIBSSH2_MACERROR_FUNC(php_ssh2_macerror_cb) {
    php_ssh2_session_data *data;
    zval zretval;
    zval args[1];
    int retval = -1;

    if (!abstract || !*abstract) {
        return -1;
    }
    data = (php_ssh2_session_data *) *abstract;
    if (!data->macerror_cb) {
        return -1;
    }

    ZVAL_STRINGL(&args[0], packet, packet_len);

    if (FAILURE == call_user_function(NULL, NULL, data->macerror_cb, &zretval, 1, args)) {
        php_error_docref(NULL, E_WARNING, "Failure calling macerror callback");
    } else {
        retval = zend_is_true(&zretval) ? 0 : -1;
    }
    if (Z_TYPE_P(&zretval) != IS_UNDEF) {
        zval_ptr_dtor(&zretval);
    }

    return retval;
}
/* }}} */

/* {{{ php_ssh2_disconnect_cb
 * Connection closed by foreign host
 */
LIBSSH2_DISCONNECT_FUNC(php_ssh2_disconnect_cb) {
    php_ssh2_session_data *data;
    zval args[3];

    if (!abstract || !*abstract) {
        return;
    }
    data = (php_ssh2_session_data *) *abstract;
    if (!data->disconnect_cb) {
        return;
    }

    ZVAL_LONG(&args[0], reason);
    ZVAL_STRINGL(&args[1], message, message_len);
    ZVAL_STRINGL(&args[2], language, language_len);

    zval retval;
    if (FAILURE == call_user_function(NULL, NULL, data->disconnect_cb, &retval, 3, args)) {
        php_error_docref(NULL, E_WARNING, "Failure calling disconnect callback");
    }

    if (!Z_ISUNDEF(retval)) {
        zval_ptr_dtor(&retval);
    }
}
/* }}} */

/* *****************
 * Userspace API *
 ***************** */

/* {{{ php_ssh2_set_callback
 * Try to set a method if it's passed in with the hash table
 */
static int php_ssh2_set_callback(LIBSSH2_SESSION *session,
                                 HashTable *ht,
                                 const char *callback,
                                 int callback_len,
                                 int callback_type,
                                 php_ssh2_session_data *data) {
    zval *handler, *copyval;
    void *internal_handler;
    zend_string *callback_zstring;

    callback_zstring = zend_string_init(callback, callback_len, 0);
    if ((handler = zend_hash_find(ht, callback_zstring)) == NULL) {
        zend_string_release(callback_zstring);
        return 0;
    }
    zend_string_release(callback_zstring);

    if (!zend_is_callable(handler, 0, NULL)) {
        return -1;
    }

    copyval = (zval *) emalloc(sizeof(zval));
    ZVAL_COPY(copyval, handler);

    switch (callback_type) {
    case LIBSSH2_CALLBACK_IGNORE:
        internal_handler = (void *) php_ssh2_ignore_cb;
        php_ssh2_callback_free(data->ignore_cb);
        data->ignore_cb = copyval;
        break;
    case LIBSSH2_CALLBACK_DEBUG:
        internal_handler = (void *) php_ssh2_debug_cb;
        php_ssh2_callback_free(data->debug_cb);
        data->debug_cb = copyval;
        break;
    case LIBSSH2_CALLBACK_MACERROR:
        internal_handler = (void *) php_ssh2_macerror_cb;
        php_ssh2_callback_free(data->macerror_cb);
        data->macerror_cb = copyval;
        break;
    case LIBSSH2_CALLBACK_DISCONNECT:
        internal_handler = (void *) php_ssh2_disconnect_cb;
        php_ssh2_callback_free(data->disconnect_cb);
        data->disconnect_cb = copyval;
        break;
    default:
        php_ssh2_callback_free(copyval);
        return -1;
    }

    libssh2_session_callback_set(session, callback_type, internal_handler);

    return 0;
}
/* }}} */

/* {{{ php_ssh2_set_method
 * Try to set a method if it's passed in with the hash table
 */
static int php_ssh2_set_method(
    LIBSSH2_SESSION *session, HashTable *ht, const char *method, int method_len, int method_type) {
    zval *value;
    zend_string *method_zstring;

    method_zstring = zend_string_init(method, method_len, 0);
    if ((value = zend_hash_find(ht, method_zstring)) == NULL) {
        zend_string_release(method_zstring);
        return 0;
    }
    zend_string_release(method_zstring);

    if ((Z_TYPE_P(value) != IS_STRING)) {
        return -1;
    }

    return libssh2_session_method_pref(session, method_type, Z_STRVAL_P(value));
}
/* }}} */

/* {{{ php_ssh2_session_connect
 * Connect to an SSH server with requested methods
 */
LIBSSH2_SESSION *php_ssh2_session_connect(const char *host, int port, zval *methods, zval *callbacks) {
    LIBSSH2_SESSION *session;
    php_ssh2_session_data *data;
    zend_string *hash_lookup_zstring;

    int domain = swoole::network::Address::verify_ip(AF_INET6, host) ? AF_INET6 : AF_INET;

    auto sock = new SocketImpl(domain, SOCK_STREAM, 0);
    if (sock->get_fd() < 0 || !sock->connect(host, port)) {
        php_error_docref(NULL, E_WARNING, "Unable to connect to %s on port %d", host, port);
        delete sock;
        return NULL;
    }

    data = (php_ssh2_session_data *) ecalloc(1, sizeof(php_ssh2_session_data));
    data->socket = sock;

    session = libssh2_session_init_ex(php_ssh2_alloc_cb, php_ssh2_free_cb, php_ssh2_realloc_cb, data);
    if (!session) {
        php_error_docref(NULL, E_WARNING, "Unable to initialize SSH2 session");
        php_ssh2_session_data_free(data);
        return NULL;
    }

    libssh2_banner_set(session, LIBSSH2_SSH_DEFAULT_BANNER " swoole-" SWOOLE_VERSION);
    libssh2_session_set_blocking(session, 0);

    /* Override method preferences */
    if (methods) {
        zval *container;

        if (php_ssh2_set_method(session, HASH_OF(methods), "kex", sizeof("kex") - 1, LIBSSH2_METHOD_KEX)) {
            php_error_docref(NULL, E_WARNING, "Failed overriding KEX method");
        }
        if (php_ssh2_set_method(session, HASH_OF(methods), "hostkey", sizeof("hostkey") - 1, LIBSSH2_METHOD_HOSTKEY)) {
            php_error_docref(NULL, E_WARNING, "Failed overriding HOSTKEY method");
        }

        hash_lookup_zstring = zend_string_init("client_to_server", sizeof("client_to_server") - 1, 0);
        if ((container = zend_hash_find(HASH_OF(methods), hash_lookup_zstring)) != NULL &&
            Z_TYPE_P(container) == IS_ARRAY) {
            if (php_ssh2_set_method(
                    session, HASH_OF(container), "crypt", sizeof("crypt") - 1, LIBSSH2_METHOD_CRYPT_CS)) {
                php_error_docref(NULL, E_WARNING, "Failed overriding client to server CRYPT method");
            }
            if (php_ssh2_set_method(session, HASH_OF(container), "mac", sizeof("mac") - 1, LIBSSH2_METHOD_MAC_CS)) {
                php_error_docref(NULL, E_WARNING, "Failed overriding client to server MAC method");
            }
            if (php_ssh2_set_method(session, HASH_OF(container), "comp", sizeof("comp") - 1, LIBSSH2_METHOD_COMP_CS)) {
                php_error_docref(NULL, E_WARNING, "Failed overriding client to server COMP method");
            }
            if (php_ssh2_set_method(session, HASH_OF(container), "lang", sizeof("lang") - 1, LIBSSH2_METHOD_LANG_CS)) {
                php_error_docref(NULL, E_WARNING, "Failed overriding client to server LANG method");
            }
        }
        zend_string_release(hash_lookup_zstring);

        hash_lookup_zstring = zend_string_init("server_to_client", sizeof("server_to_client") - 1, 0);
        if ((container = zend_hash_find(HASH_OF(methods), hash_lookup_zstring)) != NULL &&
            Z_TYPE_P(container) == IS_ARRAY) {
            if (php_ssh2_set_method(
                    session, HASH_OF(container), "crypt", sizeof("crypt") - 1, LIBSSH2_METHOD_CRYPT_SC)) {
                php_error_docref(NULL, E_WARNING, "Failed overriding server to client CRYPT method");
            }
            if (php_ssh2_set_method(session, HASH_OF(container), "mac", sizeof("mac") - 1, LIBSSH2_METHOD_MAC_SC)) {
                php_error_docref(NULL, E_WARNING, "Failed overriding server to client MAC method");
            }
            if (php_ssh2_set_method(session, HASH_OF(container), "comp", sizeof("comp") - 1, LIBSSH2_METHOD_COMP_SC)) {
                php_error_docref(NULL, E_WARNING, "Failed overriding server to client COMP method");
            }
            if (php_ssh2_set_method(session, HASH_OF(container), "lang", sizeof("lang") - 1, LIBSSH2_METHOD_LANG_SC)) {
                php_error_docref(NULL, E_WARNING, "Failed overriding server to client LANG method");
            }
        }
        zend_string_release(hash_lookup_zstring);
    }

    /* Register Callbacks */
    if (callbacks) {
        /* ignore debug disconnect macerror */

        if (php_ssh2_set_callback(
                session, HASH_OF(callbacks), "ignore", sizeof("ignore") - 1, LIBSSH2_CALLBACK_IGNORE, data)) {
            php_error_docref(NULL, E_WARNING, "Failed setting IGNORE callback");
        }

        if (php_ssh2_set_callback(
                session, HASH_OF(callbacks), "debug", sizeof("debug") - 1, LIBSSH2_CALLBACK_DEBUG, data)) {
            php_error_docref(NULL, E_WARNING, "Failed setting DEBUG callback");
        }

        if (php_ssh2_set_callback(
                session, HASH_OF(callbacks), "macerror", sizeof("macerror") - 1, LIBSSH2_CALLBACK_MACERROR, data)) {
            php_error_docref(NULL, E_WARNING, "Failed setting MACERROR callback");
        }

        if (php_ssh2_set_callback(session,
                                  HASH_OF(callbacks),
                                  "disconnect",
                                  sizeof("disconnect") - 1,
                                  LIBSSH2_CALLBACK_DISCONNECT,
                                  data)) {
            php_error_docref(NULL, E_WARNING, "Failed setting DISCONNECT callback");
        }
    }

    if (libssh2_session_handshake(session, sock->get_fd())) {
        int last_error = 0;
        char *error_msg = NULL;

        last_error = libssh2_session_last_error(session, &error_msg, NULL, 0);
        php_error_docref(NULL, E_WARNING, "Error starting up SSH connection(%d): %s", last_error, error_msg);
        libssh2_session_free(session);
        php_ssh2_session_data_free(data);
        return NULL;
    }

    return session;
}
/* }}} */

/* {{{ proto resource ssh2_connect(string host[, int port[, array methods[, array callbacks]]])
 * Establish a connection to a remote SSH server and return a resource on success, false on error
 */
PHP_FUNCTION(ssh2_connect) {
    LIBSSH2_SESSION *session;
    zval *methods = NULL, *callbacks = NULL;
    char *host;
    zend_long port = PHP_SSH2_DEFAULT_PORT;
    size_t host_len;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|la!a!", &host, &host_len, &port, &methods, &callbacks) == FAILURE) {
        return;
    }

    session = php_ssh2_session_connect(host, port, methods, callbacks);
    if (!session) {
        php_error_docref(NULL, E_WARNING, "Unable to connect to %s", host);
        RETURN_FALSE;
    }

    RETURN_RES(zend_register_resource(session, le_ssh2_session));
}
/* }}} */

/* {{{ proto resource ssh2_disconnect(resource session)
 * close a connection to a remote SSH server and return a true on success, false on error.
 */
PHP_FUNCTION(ssh2_disconnect) {
    zval *zsession;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "r", &zsession) == FAILURE) {
        RETURN_FALSE;
    }

    zend_list_close(Z_RES_P(zsession));

    RETURN_TRUE;
}
/* }}} */

/* {{{ proto void ssh2_set_timeout(resource session, long seconds [, long microseconds])
 * Set how long session operations may wait on the socket before they fail. This method takes microseconds to align
 * with stream_set_timeout, but rounds them up to milliseconds as pecl ssh2 does. A timeout of zero disables it.
 */
PHP_FUNCTION(ssh2_set_timeout) {
    LIBSSH2_SESSION *session;
    zval *zsession;
    zend_long seconds, microseconds = 0;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rl|l", &zsession, &seconds, &microseconds) == FAILURE) {
        return;
    }

    if ((session = (LIBSSH2_SESSION *) zend_fetch_resource(
             Z_RES_P(zsession), PHP_SSH2_SESSION_RES_NAME, le_ssh2_session)) == NULL) {
        return;
    }

    /* The session is nonblocking, so libssh2_session_set_timeout() would have no effect. Round in double, since the
     * integer arithmetic pecl ssh2 uses can overflow. */
    double timeout = seconds + std::ceil(microseconds / 1000.0) / 1000.0;
    ssh2_get_socket(session)->set_timeout(timeout == 0 ? -1 : timeout, SW_TIMEOUT_READ | SW_TIMEOUT_WRITE);
}
/* }}} */

/* {{{ proto void ssh2_keepalive_config(resource session, bool want_reply, int interval)
 * Set how often keepalive messages should be sent. interval is the number
 * of seconds that can pass without any I/O; use 0 (the default) to disable
 * keepalives. want_reply indicates whether the keepalive messages should
 * request a response from the server.
 */
PHP_FUNCTION(ssh2_keepalive_config) {
    LIBSSH2_SESSION *session;
    zval *zsession;
    zend_bool want_reply;
    zend_long interval;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rbl", &zsession, &want_reply, &interval) == FAILURE) {
        return;
    }

    if (interval < 0 || interval > UINT_MAX) {
        php_error_docref(NULL, E_WARNING, "Argument #3 ($interval) must be between 0 and %u", UINT_MAX);
        return;
    }

    if ((session = (LIBSSH2_SESSION *) zend_fetch_resource(
             Z_RES_P(zsession), PHP_SSH2_SESSION_RES_NAME, le_ssh2_session)) == NULL) {
        return;
    }

    libssh2_keepalive_config(session, want_reply, (unsigned int) interval);
}
/* }}} */

/* {{{ proto int|false ssh2_keepalive_send(resource session)
 * Send a keepalive message if needed. Returns the number of seconds you
 * can sleep before you need to call this function again, or false on error.
 */
PHP_FUNCTION(ssh2_keepalive_send) {
    LIBSSH2_SESSION *session;
    zval *zsession;
    int seconds_to_next;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "r", &zsession) == FAILURE) {
        return;
    }

    if ((session = (LIBSSH2_SESSION *) zend_fetch_resource(
             Z_RES_P(zsession), PHP_SSH2_SESSION_RES_NAME, le_ssh2_session)) == NULL) {
        return;
    }

    if (libssh2_keepalive_send(session, &seconds_to_next)) {
        RETURN_FALSE;
    }

    RETURN_LONG(seconds_to_next);
}
/* }}} */

/* {{{ proto array ssh2_methods_negotiated(resource session)
 * Return list of negotiaed methods
 */
PHP_FUNCTION(ssh2_methods_negotiated) {
    LIBSSH2_SESSION *session;
    zval *zsession, endpoint;
    char *kex, *hostkey, *crypt_cs, *crypt_sc, *mac_cs, *mac_sc, *comp_cs, *comp_sc, *lang_cs, *lang_sc;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "r", &zsession) == FAILURE) {
        return;
    }

    if ((session = (LIBSSH2_SESSION *) zend_fetch_resource(
             Z_RES_P(zsession), PHP_SSH2_SESSION_RES_NAME, le_ssh2_session)) == NULL) {
        RETURN_FALSE;
    }

    kex = (char *) libssh2_session_methods(session, LIBSSH2_METHOD_KEX);
    hostkey = (char *) libssh2_session_methods(session, LIBSSH2_METHOD_HOSTKEY);
    crypt_cs = (char *) libssh2_session_methods(session, LIBSSH2_METHOD_CRYPT_CS);
    crypt_sc = (char *) libssh2_session_methods(session, LIBSSH2_METHOD_CRYPT_SC);
    mac_cs = (char *) libssh2_session_methods(session, LIBSSH2_METHOD_MAC_CS);
    mac_sc = (char *) libssh2_session_methods(session, LIBSSH2_METHOD_MAC_SC);
    comp_cs = (char *) libssh2_session_methods(session, LIBSSH2_METHOD_COMP_CS);
    comp_sc = (char *) libssh2_session_methods(session, LIBSSH2_METHOD_COMP_SC);
    lang_cs = (char *) libssh2_session_methods(session, LIBSSH2_METHOD_LANG_CS);
    lang_sc = (char *) libssh2_session_methods(session, LIBSSH2_METHOD_LANG_SC);

    array_init(return_value);
    add_assoc_string(return_value, "kex", kex);
    add_assoc_string(return_value, "hostkey", hostkey);

    array_init(&endpoint);
    add_assoc_string(&endpoint, "crypt", crypt_cs);
    add_assoc_string(&endpoint, "mac", mac_cs);
    add_assoc_string(&endpoint, "comp", comp_cs);
    add_assoc_string(&endpoint, "lang", lang_cs);
    add_assoc_zval(return_value, "client_to_server", &endpoint);

    array_init(&endpoint);
    add_assoc_string(&endpoint, "crypt", crypt_sc);
    add_assoc_string(&endpoint, "mac", mac_sc);
    add_assoc_string(&endpoint, "comp", comp_sc);
    add_assoc_string(&endpoint, "lang", lang_sc);
    add_assoc_zval(return_value, "server_to_client", &endpoint);
}
/* }}} */

/* {{{ proto string ssh2_fingerprint(resource session[, int flags])
 * Returns a server hostkey hash from an active session
 * Defaults to MD5 fingerprint encoded as ASCII hex values
 */
PHP_FUNCTION(ssh2_fingerprint) {
    LIBSSH2_SESSION *session;
    zval *zsession;
    const char *fingerprint;
    zend_long flags = 0;
    size_t i, fingerprint_len;
    int hash_type;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "r|l", &zsession, &flags) == FAILURE) {
        return;
    }
    if (flags & PHP_SSH2_FINGERPRINT_SHA256) {
        fingerprint_len = SHA256_DIGEST_LENGTH;
        hash_type = LIBSSH2_HOSTKEY_HASH_SHA256;
    } else if (flags & PHP_SSH2_FINGERPRINT_SHA1) {
        fingerprint_len = SHA_DIGEST_LENGTH;
        hash_type = LIBSSH2_HOSTKEY_HASH_SHA1;
    } else {
        fingerprint_len = MD5_DIGEST_LENGTH;
        hash_type = LIBSSH2_HOSTKEY_HASH_MD5;
    }

    if ((session = (LIBSSH2_SESSION *) zend_fetch_resource(
             Z_RES_P(zsession), PHP_SSH2_SESSION_RES_NAME, le_ssh2_session)) == NULL) {
        RETURN_FALSE;
    }

    fingerprint = (char *) libssh2_hostkey_hash(session, hash_type);
    if (!fingerprint) {
        php_error_docref(NULL, E_WARNING, "Unable to retrieve fingerprint from specified session");
        RETURN_FALSE;
    }

    for (i = 0; i < fingerprint_len; i++) {
        if (fingerprint[i] != '\0') {
            goto fingerprint_good;
        }
    }
    php_error_docref(NULL, E_WARNING, "No fingerprint available using specified hash");
    RETURN_NULL();
fingerprint_good:
    if (flags & PHP_SSH2_FINGERPRINT_RAW) {
        RETURN_STRINGL(fingerprint, fingerprint_len);
    } else {
        char *hexchars;

        hexchars = (char *) emalloc((fingerprint_len * 2) + 1);
        for (i = 0; i < fingerprint_len; i++) {
            snprintf(hexchars + (2 * i), 3, "%02X", (unsigned char) fingerprint[i]);
        }
        ZVAL_STRINGL(return_value, hexchars, 2 * fingerprint_len);
        efree(hexchars);
    }
}
/* }}} */

/* {{{ proto array ssh2_hostkey(resource session)
 * Returns the server's raw host key and type
 */
PHP_FUNCTION(ssh2_hostkey) {
    LIBSSH2_SESSION *session;
    zval *zsession;
    const char *hostkey;
    size_t hostkey_len;
    int type;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "r", &zsession) == FAILURE) {
        return;
    }

    if ((session = (LIBSSH2_SESSION *) zend_fetch_resource(
             Z_RES_P(zsession), PHP_SSH2_SESSION_RES_NAME, le_ssh2_session)) == NULL) {
        RETURN_FALSE;
    }

    hostkey = libssh2_session_hostkey(session, &hostkey_len, &type);
    if (!hostkey) {
        RETURN_FALSE;
    }

    array_init(return_value);
    add_assoc_stringl(return_value, "key", (char *) hostkey, hostkey_len);
    add_assoc_long(return_value, "type", type);
}
/* }}} */

/* {{{ proto array ssh2_auth_none(resource session, string username)
 * Attempt "none" authentication, returns a list of allowed methods on failed authentication,
 * false on utter failure, or true on success
 */
PHP_FUNCTION(ssh2_auth_none) {
    LIBSSH2_SESSION *session;
    zval *zsession;
    char *username, *methods, *s, *p;
    size_t username_len;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rs", &zsession, &username, &username_len) == FAILURE) {
        return;
    }

    if ((session = (LIBSSH2_SESSION *) zend_fetch_resource(
             Z_RES_P(zsession), PHP_SSH2_SESSION_RES_NAME, le_ssh2_session)) == NULL) {
        RETURN_FALSE;
    }

    s = methods = libssh2_userauth_list(session, username, username_len);
    if (!methods) {
        /* Either bad failure, or unexpected success */
        RETURN_BOOL(libssh2_userauth_authenticated(session));
    }

    array_init(return_value);
    while ((p = strchr(s, ','))) {
        if ((p - s) > 0) {
            add_next_index_stringl(return_value, s, p - s);
        }
        s = p + 1;
    }
    if (strlen(s)) {
        add_next_index_string(return_value, s);
    }
}
/* }}} */

static void kbd_callback(const char *name,
                         int name_len,
                         const char *instruction,
                         int instruction_len,
                         int num_prompts,
                         const LIBSSH2_USERAUTH_KBDINT_PROMPT *prompts,
                         LIBSSH2_USERAUTH_KBDINT_RESPONSE *responses,
                         void **abstract) {
    (void) name;
    (void) name_len;
    (void) instruction;
    (void) instruction_len;
    (void) prompts;

    auto session_data = (php_ssh2_session_data **) abstract;

    for (int i = 0; i < num_prompts; i++) {
        responses[i].text = NULL;
        responses[i].length = 0;
    }

    if (num_prompts >= 1 && session_data && *session_data && (*session_data)->kbd_password) {
        /* libssh2 releases response text through the session's system free() callback. */
        auto data = *session_data;
        responses[0].text = (char *) malloc(data->kbd_password_len + 1);
        if (responses[0].text) {
            memcpy(responses[0].text, data->kbd_password, data->kbd_password_len);
            responses[0].text[data->kbd_password_len] = '\0';
            responses[0].length = (unsigned int) data->kbd_password_len;
        }
    }
}

/* {{{ proto bool ssh2_auth_password(resource session, string username, string password)
 * Authenticate over SSH using a plain password
 */
PHP_FUNCTION(ssh2_auth_password) {
    LIBSSH2_SESSION *session;
    zval *zsession;
    zend_string *username, *password;
    char *userauthlist;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rSS", &zsession, &username, &password) == FAILURE) {
        return;
    }

    SSH2_FETCH_NONAUTHENTICATED_SESSION(session, zsession);

    userauthlist = libssh2_userauth_list(session, username->val, username->len);

    if (userauthlist != NULL) {
        auto session_data = (php_ssh2_session_data **) libssh2_session_abstract(session);
        (*session_data)->kbd_password = password->val;
        (*session_data)->kbd_password_len = password->len;

        int kbd_ok = 0;
        if (strstr(userauthlist, "keyboard-interactive") != NULL) {
            kbd_ok = (libssh2_userauth_keyboard_interactive(session, username->val, &kbd_callback) == 0);
        }

        (*session_data)->kbd_password = NULL;
        (*session_data)->kbd_password_len = 0;

        if (kbd_ok) {
            RETURN_TRUE;
        }

        /* TODO: Support password change callback */
        if (libssh2_userauth_password_ex(session, username->val, username->len, password->val, password->len, NULL)) {
            php_error_docref(NULL, E_WARNING, "Authentication failed for %s using password", username->val);
            RETURN_FALSE;
        }
    }

    RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool ssh2_auth_pubkey_file(resource session, string username, string pubkeyfile, string privkeyfile[,
 * string passphrase]) Authenticate using a public key
 */
PHP_FUNCTION(ssh2_auth_pubkey_file) {
    LIBSSH2_SESSION *session;
    zval *zsession;
    zend_string *username, *pubkey, *privkey, *passphrase = nullptr;
#ifndef PHP_WIN32
    zend_string *newpath;
    struct passwd *pws;
#endif

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rSSS|S", &zsession, &username, &pubkey, &privkey, &passphrase) ==
        FAILURE) {
        return;
    }

    if (php_check_open_basedir(ZSTR_VAL(pubkey)) || php_check_open_basedir(ZSTR_VAL(privkey))) {
        RETURN_FALSE;
    }

    SSH2_FETCH_NONAUTHENTICATED_SESSION(session, zsession);
#ifndef PHP_WIN32
    /* Explode '~/paths' stopgap fix because libssh2 does not accept tilde for homedir
      This should be ifdef'ed when a fix is available to support older libssh2 versions*/
    pws = getpwuid(geteuid());
    if (ZSTR_LEN(pubkey) >= 2 && *(ZSTR_VAL(pubkey)) == '~' && *(ZSTR_VAL(pubkey) + 1) == '/') {
        newpath = zend_string_alloc(strlen(pws->pw_dir) + ZSTR_LEN(pubkey), 0);
        strcpy(ZSTR_VAL(newpath), pws->pw_dir);
        strcat(ZSTR_VAL(newpath), ZSTR_VAL(pubkey) + 1);
        zend_string_release(pubkey);
        pubkey = newpath;
    }
    if (ZSTR_LEN(privkey) >= 2 && *(ZSTR_VAL(privkey)) == '~' && *(ZSTR_VAL(privkey) + 1) == '/') {
        newpath = zend_string_alloc(strlen(pws->pw_dir) + ZSTR_LEN(privkey), 0);
        strcpy(ZSTR_VAL(newpath), pws->pw_dir);
        strcat(ZSTR_VAL(newpath), ZSTR_VAL(privkey) + 1);
        zend_string_release(privkey);
        privkey = newpath;
    }
#endif

    auto passphrase_ptr = passphrase ? ZSTR_VAL(passphrase) : nullptr;

    /* TODO: Support passphrase callback */
    if (libssh2_userauth_publickey_fromfile_ex(
            session, ZSTR_VAL(username), ZSTR_LEN(username), ZSTR_VAL(pubkey), ZSTR_VAL(privkey), passphrase_ptr)) {
        char *buf;
        int len;
        libssh2_session_last_error(session, &buf, &len, 0);
        php_error_docref(NULL, E_WARNING, "Authentication failed for %s using public key: %s", ZSTR_VAL(username), buf);
        RETURN_FALSE;
    }

    RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool ssh2_auth_pubkey(resource session, string username, string pubkey, string privkey[, string
 * passphrase]) Authenticate using a public key
 */
PHP_FUNCTION(ssh2_auth_pubkey) {
    LIBSSH2_SESSION *session;
    zval *zsession;
    zend_string *username, *pubkey, *privkey, *passphrase = nullptr;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rSSS|S", &zsession, &username, &pubkey, &privkey, &passphrase) ==
        FAILURE) {
        return;
    }

    auto passphrase_ptr = passphrase ? ZSTR_VAL(passphrase) : nullptr;

    SSH2_FETCH_NONAUTHENTICATED_SESSION(session, zsession);

    if (libssh2_userauth_publickey_frommemory(session,
                                              ZSTR_VAL(username),
                                              ZSTR_LEN(username),
                                              ZSTR_VAL(pubkey),
                                              ZSTR_LEN(pubkey),
                                              ZSTR_VAL(privkey),
                                              ZSTR_LEN(privkey),
                                              passphrase_ptr)) {
        char *buf;
        int len;
        libssh2_session_last_error(session, &buf, &len, 0);
        php_error_docref(NULL, E_WARNING, "Authentication failed for %s using public key: %s", ZSTR_VAL(username), buf);
        RETURN_FALSE;
    }

    RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool ssh2_auth_hostbased_file(resource session, string username, string hostname, string pubkeyfile, string
 * privkeyfile[, string passphrase[, string local_username]]) Authenticate using a hostkey
 */
PHP_FUNCTION(ssh2_auth_hostbased_file) {
    LIBSSH2_SESSION *session;
    zval *zsession;
    char *username, *hostname, *pubkey, *privkey, *passphrase = NULL, *local_username = NULL;
    size_t username_len, hostname_len, pubkey_len, privkey_len, passphrase_len, local_username_len;

    if (zend_parse_parameters(ZEND_NUM_ARGS(),
                              "rssss|s!s!",
                              &zsession,
                              &username,
                              &username_len,
                              &hostname,
                              &hostname_len,
                              &pubkey,
                              &pubkey_len,
                              &privkey,
                              &privkey_len,
                              &passphrase,
                              &passphrase_len,
                              &local_username,
                              &local_username_len) == FAILURE) {
        return;
    }

    if (php_check_open_basedir(pubkey) || php_check_open_basedir(privkey)) {
        RETURN_FALSE;
    }

    SSH2_FETCH_NONAUTHENTICATED_SESSION(session, zsession);

    if (!local_username) {
        local_username = username;
        local_username_len = username_len;
    }

    /* TODO: Support passphrase callback */
    if (libssh2_userauth_hostbased_fromfile_ex(session,
                                               username,
                                               username_len,
                                               pubkey,
                                               privkey,
                                               passphrase,
                                               hostname,
                                               hostname_len,
                                               local_username,
                                               local_username_len)) {
        php_error_docref(NULL, E_WARNING, "Authentication failed for %s using hostbased public key", username);
        RETURN_FALSE;
    }

    RETURN_TRUE;
}
/* }}} */

/* {{{ proto resource ssh2_forward_listen(resource session, int port[, string host[, long max_connections]])
 * Bind a port on the remote server and listen for connections
 */
PHP_FUNCTION(ssh2_forward_listen) {
    zval *zsession;
    LIBSSH2_SESSION *session;
    LIBSSH2_LISTENER *listener;
    php_ssh2_listener_data *data;
    zend_long port;
    char *host = NULL;
    size_t host_len;
    zend_long max_connections = PHP_SSH2_LISTEN_MAX_QUEUED;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rl|sl", &zsession, &port, &host, &host_len, &max_connections) ==
        FAILURE) {
        return;
    }

    SSH2_FETCH_AUTHENTICATED_SESSION(session, zsession);

    listener = libssh2_channel_forward_listen_ex(session, host, port, NULL, max_connections);

    if (!listener) {
        php_error_docref(NULL, E_WARNING, "Failure listening on remote port");
        RETURN_FALSE;
    }

    data = (php_ssh2_listener_data *) emalloc(sizeof(php_ssh2_listener_data));
    data->session = session;
    data->session_rsrc = Z_RES_P(zsession);
    Z_ADDREF_P(zsession);
    data->listener = listener;

    RETURN_RES(zend_register_resource(data, le_ssh2_listener));
}
/* }}} */

/* {{{ proto stream ssh2_forward_accept(resource listener[, string &shost[, long &sport]])
 * Accept a connection created by a listener
 */
PHP_FUNCTION(ssh2_forward_accept) {
    zval *zlistener;
    php_ssh2_listener_data *data;
    LIBSSH2_CHANNEL *channel;
    php_ssh2_channel_data *channel_data;
    php_stream *stream;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "r", &zlistener) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_listener_data *) zend_fetch_resource(
             Z_RES_P(zlistener), PHP_SSH2_LISTENER_RES_NAME, le_ssh2_listener)) == NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;
    channel = libssh2_channel_forward_accept(data->listener);

    if (!channel) {
        RETURN_FALSE;
    }

    channel_data = php_ssh2_channel_data_create(channel, data->session_rsrc, false);

    stream = php_stream_alloc(&php_ssh2_channel_stream_ops, channel_data, 0, "r+");
    if (!stream) {
        php_error_docref(NULL, E_WARNING, "Failure allocating stream");
        efree(channel_data);
        ssh2_release_channel(session, channel);
        RETURN_FALSE;
    }

    GC_ADDREF(channel_data->session_rsrc);

    php_stream_to_zval(stream, return_value);
}
/* }}} */

/* {{{ proto int ssh2_poll(array &polldes[, int timeout])
 * Poll the channels/listeners in polldes for activity
 * polldes is an array of arrays, each with 'resource' and 'events' elements
 * Each subarray will be populated with an revents element on return
 */
PHP_FUNCTION(ssh2_poll) {
    zval *zdesc, *subarray;
    zend_long timeout = PHP_SSH2_DEFAULT_POLL_TIMEOUT;
    zend_ulong index;
    zend_string *key;
    zend_resource *session_rsrc = nullptr;
    int le_stream = php_file_le_stream();
    int le_pstream = php_file_le_pstream();
    bool mixed_sessions = false;

    struct PollEntry {
        zval key;
        zval resource;
    };
    std::vector<PollEntry> entries;
    std::vector<LIBSSH2_POLLFD> pollfds;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "a/|l", &zdesc, &timeout) == FAILURE) {
        return;
    }

    // A warning handler can replace $polldes; keep the array being walked alive.
    HashTable *descriptors = Z_ARRVAL_P(zdesc);
    GC_ADDREF(descriptors);
    ZEND_HASH_FOREACH_KEY_VAL(descriptors, index, key, subarray) {
        zval *zevents, *zresource;
        zend_resource *entry_session_rsrc;
        LIBSSH2_POLLFD pollfd{};

        ZVAL_DEREF(subarray);
        if (Z_TYPE_P(subarray) != IS_ARRAY) {
            php_error_docref(NULL, E_WARNING, "Invalid element in poll array, not a sub array");
            continue;
        }

        zevents = zend_hash_str_find_deref(Z_ARRVAL_P(subarray), ZEND_STRL("events"));
        if (zevents == NULL || Z_TYPE_P(zevents) != IS_LONG) {
            php_error_docref(NULL, E_WARNING, "Invalid data in subarray, no events element, or not a bitmask");
            continue;
        }

        zresource = zend_hash_str_find_deref(Z_ARRVAL_P(subarray), ZEND_STRL("resource"));
        if (zresource == NULL || Z_TYPE_P(zresource) != IS_RESOURCE) {
            php_error_docref(NULL, E_WARNING, "Invalid data in subarray, no resource element, or not of type resource");
            continue;
        }

        pollfd.events = Z_LVAL_P(zevents);
        auto res = Z_RES_P(zresource);
        if (res->type == le_ssh2_listener) {
            auto listener_data = (php_ssh2_listener_data *) res->ptr;
            if (!php_ssh2_session_is_open(listener_data->session_rsrc)) {
                php_error_docref(NULL, E_WARNING, "Cannot poll a listener after its session is closed");
                continue;
            }
            pollfd.type = LIBSSH2_POLLFD_LISTENER;
            pollfd.fd.listener = listener_data->listener;
            entry_session_rsrc = listener_data->session_rsrc;
        } else if ((res->type == le_stream || res->type == le_pstream) &&
                   ((php_stream *) res->ptr)->ops == &php_ssh2_channel_stream_ops) {
            auto channel_data = (php_ssh2_channel_data *) ((php_stream *) res->ptr)->abstract;
            if (!php_ssh2_session_is_open(channel_data->session_rsrc)) {
                php_error_docref(NULL, E_WARNING, "Cannot poll a channel after its session is closed");
                continue;
            }
            pollfd.type = LIBSSH2_POLLFD_CHANNEL;
            pollfd.fd.channel = channel_data->channel;
            entry_session_rsrc = channel_data->session_rsrc;
        } else {
            php_error_docref(
                NULL, E_WARNING, "Invalid resource type in subarray: %s", zend_rsrc_list_get_rsrc_type(res));
            continue;
        }

        // A coroutine can wait on only one session socket at a time.
        if (session_rsrc && entry_session_rsrc != session_rsrc) {
            php_error_docref(NULL, E_WARNING, "Cannot poll resources from more than one session");
            mixed_sessions = true;
            break;
        }
        if (!session_rsrc) {
            session_rsrc = entry_session_rsrc;
            GC_ADDREF(session_rsrc);
        }

        PollEntry entry;
        if (key) {
            ZVAL_STR_COPY(&entry.key, key);
        } else {
            ZVAL_LONG(&entry.key, index);
        }
        ZVAL_COPY(&entry.resource, zresource);
        entries.push_back(entry);
        pollfds.push_back(pollfd);
    }
    ZEND_HASH_FOREACH_END();
    zend_array_release(descriptors);

    if (EG(exception)) {
        // A warning handler threw; don't wait with the exception pending
    } else if (mixed_sessions) {
        RETVAL_LONG(-1);
    } else if (entries.empty()) {
        // Like libssh2_poll() without descriptors, wait for the timeout
        RETVAL_LONG(0);
        if (timeout != 0) {
            auto co = swoole::Coroutine::get_current_safe();
            co->yield_ex(timeout);
            if (co->is_canceled()) {
                RETVAL_LONG(-1);
            }
        }
    } else {
        size_t count = entries.size();
        auto count_events = [&]() {
            return std::count_if(pollfds.begin(), pollfds.begin() + count, [](const LIBSSH2_POLLFD &pollfd) {
                return pollfd.revents != 0;
            });
        };
        // A warning handler may have disconnected the session
        bool session_closed = !php_ssh2_session_is_open(session_rsrc);
        bool failed = false;
        SocketImpl *socket = nullptr;

        if (!session_closed) {
            auto session =
                (LIBSSH2_SESSION *) zend_fetch_resource(session_rsrc, PHP_SSH2_SESSION_RES_NAME, le_ssh2_session);
            socket = ssh2_get_socket(session);
            socket->check_bound_co(SW_EVENT_READ);
            socket->check_bound_co(SW_EVENT_WRITE);

            // libssh2_poll() checks the requested events before reading the session socket. This entry
            // shows that it read the socket afterwards, so newly buffered events need another check.
            LIBSSH2_POLLFD socket_pollfd{};
            socket_pollfd.type = LIBSSH2_POLLFD_SOCKET;
            socket_pollfd.fd.socket = socket->get_fd();
            socket_pollfd.events = LIBSSH2_POLLFD_POLLIN;
            pollfds.push_back(socket_pollfd);
        }

        long started = swoole::time<std::chrono::milliseconds>(true);
        bool rescanned = false;
        while (!session_closed) {
            // Another coroutine may have disconnected the session or closed a stream during the wait
            if (!php_ssh2_session_is_open(session_rsrc)) {
                session_closed = true;
                break;
            }
            for (size_t i = 0; i < count; i++) {
                if (Z_RES(entries[i].resource)->type == -1) {
                    pollfds[i].revents = LIBSSH2_POLLFD_POLLNVAL;
                }
            }
            if (count_events() > 0) {
                break;
            }

            if (libssh2_poll(pollfds.data(), count + 1, 0) < 0) {
                failed = true;
                break;
            }
            if (count_events() > 0) {
                break;
            }

            if (pollfds[count].revents) {
                if (!rescanned) {
                    rescanned = true;
                    continue;
                }
                // libssh2 does not mark the session closed when the peer closes the connection,
                // so the socket stays readable without making progress.
                if (!socket->check_liveness()) {
                    libssh2_poll(pollfds.data(), count + 1, 0);
                    session_closed = true;
                    break;
                }
            }

            if (timeout == 0) {
                break;
            }
            double remaining = -1;
            if (timeout > 0) {
                remaining = timeout - (swoole::time<std::chrono::milliseconds>(true) - started) / 1000.0;
                if (remaining <= 0) {
                    break;
                }
            }
            if (pollfds[count].revents) {
                continue;
            }
            // After a timeout or disconnect, the checks above report the final state
            if (!socket->poll(SW_EVENT_READ, remaining) && php_ssh2_session_is_open(session_rsrc) &&
                !socket->is_timedout()) {
                failed = true;
                break;
            }
            rescanned = false;
        }

        if (session_closed) {
            for (size_t i = 0; i < count; i++) {
                pollfds[i].revents |= LIBSSH2_POLLFD_SESSION_CLOSED |
                                      (pollfds[i].type == LIBSSH2_POLLFD_CHANNEL ? LIBSSH2_POLLFD_CHANNEL_CLOSED
                                                                                 : LIBSSH2_POLLFD_LISTENER_CLOSED);
            }
        }

        // Other coroutines, or a destructor run by replacing revents, can change $polldes; write back by key,
        // and only to entries that still name the polled resource.
        for (size_t i = 0; i < count && Z_TYPE_P(zdesc) == IS_ARRAY; i++) {
            SEPARATE_ARRAY(zdesc);
            if (Z_TYPE(entries[i].key) == IS_STRING) {
                subarray = zend_hash_find(Z_ARRVAL_P(zdesc), Z_STR(entries[i].key));
            } else {
                subarray = zend_hash_index_find(Z_ARRVAL_P(zdesc), Z_LVAL(entries[i].key));
            }
            if (subarray == NULL) {
                continue;
            }
            ZVAL_DEREF(subarray);
            if (Z_TYPE_P(subarray) != IS_ARRAY) {
                continue;
            }
            zval *zresource = zend_hash_str_find_deref(Z_ARRVAL_P(subarray), ZEND_STRL("resource"));
            if (zresource == NULL || Z_TYPE_P(zresource) != IS_RESOURCE ||
                Z_RES_P(zresource) != Z_RES(entries[i].resource)) {
                continue;
            }
            SEPARATE_ARRAY(subarray);
            add_assoc_long(subarray, "revents", pollfds[i].revents);
        }

        RETVAL_LONG(failed ? -1 : count_events());
    }

    for (auto &entry : entries) {
        zval_ptr_dtor(&entry.key);
        zval_ptr_dtor(&entry.resource);
    }
    if (session_rsrc) {
        zend_list_delete(session_rsrc);
    }
}
/* }}} */

/* ***********************
 * Publickey Subsystem *
 *********************** */

/* {{{ proto resource ssh2_publickey_init(resource connection)
Initialize the publickey subsystem */
PHP_FUNCTION(ssh2_publickey_init) {
    zval *zsession;
    LIBSSH2_SESSION *session;
    LIBSSH2_PUBLICKEY *pkey;
    php_ssh2_pkey_subsys_data *data;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "r", &zsession) == FAILURE) {
        return;
    }

    SSH2_FETCH_AUTHENTICATED_SESSION(session, zsession);

    pkey = libssh2_publickey_init(session);

    if (!pkey) {
        // The session can be disconnected and freed while the call waits
        if (!php_ssh2_session_is_open(Z_RES_P(zsession))) {
            RETURN_FALSE;
        }
        int last_error = 0;
        char *error_msg = NULL;

        last_error = libssh2_session_last_error(session, &error_msg, NULL, 0);
        php_error_docref(NULL, E_WARNING, "Unable to initialize publickey subsystem(%d) %s", last_error, error_msg);
        RETURN_FALSE;
    }

    data = (php_ssh2_pkey_subsys_data *) emalloc(sizeof(php_ssh2_pkey_subsys_data));
    data->session = session;
    data->session_rsrc = Z_RES_P(zsession);
    Z_ADDREF_P(zsession);
    data->pkey = pkey;

    RETURN_RES(zend_register_resource(data, le_ssh2_pkey_subsys));
}
/* }}} */

/* {{{ proto bool ssh2_publickey_add(resource pkey, string algoname, string blob[, bool overwrite=FALSE [,array
attributes=NULL]]) Add an additional publickey */
PHP_FUNCTION(ssh2_publickey_add) {
    zval *zpkey_data, *zattrs = NULL;
    php_ssh2_pkey_subsys_data *data;
    char *algo, *blob;
    size_t algo_len, blob_len;
    unsigned long num_attrs = 0;
    libssh2_publickey_attribute *attrs = NULL;
    zend_bool overwrite = 0;

    if (zend_parse_parameters(
            ZEND_NUM_ARGS(), "rss|ba", &zpkey_data, &algo, &algo_len, &blob, &blob_len, &overwrite, &zattrs) ==
        FAILURE) {
        return;
    }

    if ((data = (php_ssh2_pkey_subsys_data *) zend_fetch_resource(
             Z_RES_P(zpkey_data), PHP_SSH2_PKEY_SUBSYS_RES_NAME, le_ssh2_pkey_subsys)) == NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;

    if (zattrs) {
        HashPosition pos;
        zval *attr_val;
        unsigned long current_attr = 0;

        num_attrs = zend_hash_num_elements(Z_ARRVAL_P(zattrs));
        attrs = (libssh2_publickey_attribute *) safe_emalloc(num_attrs, sizeof(libssh2_publickey_attribute), 0);

        for (zend_hash_internal_pointer_reset_ex(Z_ARRVAL_P(zattrs), &pos);
             (attr_val = zend_hash_get_current_data_ex(Z_ARRVAL_P(zattrs), &pos)) != NULL;
             zend_hash_move_forward_ex(Z_ARRVAL_P(zattrs), &pos)) {
            zend_string *key;
            int type;
            zend_ulong idx;
            zval copyval = *attr_val;

            type = zend_hash_get_current_key_ex(Z_ARRVAL_P(zattrs), &key, &idx, &pos);
            if (type == HASH_KEY_NON_EXISTENT) {
                /* All but impossible */
                break;
            }
            if (type == HASH_KEY_IS_LONG) {
                /* Malformed, ignore */
                php_error_docref(NULL, E_WARNING, "Malformed attirbute array, contains numeric index");
                num_attrs--;
                continue;
            }

            if (!key || (key->len == 1 && key->val[0] == '*')) {
                /* Empty key, ignore */
                php_error_docref(NULL, E_WARNING, "Empty attribute key");
                num_attrs--;
                continue;
            }

            zval_copy_ctor(&copyval);
            // TODO Sean-Der
            // Z_UNSET_ISREF_P(&copyval);
            // Z_SET_REFCOUNT_P(&copyval, 1);
            convert_to_string(&copyval);

            if (key->val[0] == '*') {
                attrs[current_attr].mandatory = 1;
                attrs[current_attr].name = key->val + 1;
                attrs[current_attr].name_len = key->len - 2;
            } else {
                attrs[current_attr].mandatory = 0;
                attrs[current_attr].name = key->val;
                attrs[current_attr].name_len = key->len - 1;
            }
            attrs[current_attr].value_len = Z_STRLEN(copyval);
            attrs[current_attr].value = Z_STRVAL(copyval);

            /* copyval deliberately not dtor'd, we're stealing the string */
            current_attr++;
        }
    }

    if (libssh2_publickey_add_ex(data->pkey,
                                 (unsigned char *) algo,
                                 algo_len,
                                 (unsigned char *) blob,
                                 blob_len,
                                 overwrite,
                                 num_attrs,
                                 attrs)) {
        php_error_docref(NULL, E_WARNING, "Unable to add %s key", algo);
        RETVAL_FALSE;
    } else {
        RETVAL_TRUE;
    }

    if (attrs) {
        unsigned long i;

        for (i = 0; i < num_attrs; i++) {
            /* name doesn't need freeing */
            // TODO Sean-Der
            // efree(attrs[i].value);
        }
        efree(attrs);
    }
}
/* }}} */

/* {{{ proto bool ssh2_publickey_remove(resource pkey, string algoname, string blob)
Remove a publickey entry */
PHP_FUNCTION(ssh2_publickey_remove) {
    zval *zpkey_data;
    php_ssh2_pkey_subsys_data *data;
    char *algo, *blob;
    size_t algo_len, blob_len;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rss", &zpkey_data, &algo, &algo_len, &blob, &blob_len) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_pkey_subsys_data *) zend_fetch_resource(
             Z_RES_P(zpkey_data), PHP_SSH2_PKEY_SUBSYS_RES_NAME, le_ssh2_pkey_subsys)) == NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    auto session = data->session;

    if (libssh2_publickey_remove_ex(data->pkey, (unsigned char *) algo, algo_len, (unsigned char *) blob, blob_len)) {
        php_error_docref(NULL, E_WARNING, "Unable to remove %s key", algo);
        RETURN_FALSE;
    }

    RETURN_TRUE;
}
/* }}} */

/* {{{ proto array ssh2_publickey_list(resource pkey)
List currently installed publickey entries */
PHP_FUNCTION(ssh2_publickey_list) {
    zval *zpkey_data;
    php_ssh2_pkey_subsys_data *data;
    unsigned long num_keys, i;
    libssh2_publickey_list *keys;
    zend_string *hash_key_zstring;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "r", &zpkey_data) == FAILURE) {
        return;
    }

    if ((data = (php_ssh2_pkey_subsys_data *) zend_fetch_resource(
             Z_RES_P(zpkey_data), PHP_SSH2_PKEY_SUBSYS_RES_NAME, le_ssh2_pkey_subsys)) == NULL) {
        RETURN_FALSE;
    }

    if (!php_ssh2_session_is_open(data->session_rsrc)) {
        RETURN_FALSE;
    }

    if (libssh2_publickey_list_fetch(data->pkey, &num_keys, &keys)) {
        php_error_docref(NULL, E_WARNING, "Unable to list keys on remote server");
        RETURN_FALSE;
    }

    array_init(return_value);
    for (i = 0; i < num_keys; i++) {
        zval key, attrs;
        unsigned long j;

        array_init(&key);

        add_assoc_stringl(&key, "name", (char *) keys[i].name, keys[i].name_len);
        add_assoc_stringl(&key, "blob", (char *) keys[i].blob, keys[i].blob_len);

        array_init(&attrs);
        for (j = 0; j < keys[i].num_attrs; j++) {
            zval attr;

            ZVAL_STRINGL(&attr, keys[i].attrs[j].value, keys[i].attrs[j].value_len);
            hash_key_zstring = zend_string_init(keys[i].attrs[j].name, keys[i].attrs[j].name_len, 0);
            zend_hash_add(Z_ARRVAL_P(&attrs), hash_key_zstring, &attr);
            zend_string_release(hash_key_zstring);
        }
        add_assoc_zval(&key, "attrs", &attrs);

        add_next_index_zval(return_value, &key);
    }

    libssh2_publickey_list_free(data->pkey, keys);
}
/* }}} */

/* {{{ proto array ssh2_auth_agent(resource session, string username)
Authenticate using the ssh agent */
PHP_FUNCTION(ssh2_auth_agent) {
#ifdef PHP_SSH2_AGENT_AUTH
    zval *zsession;
    char *username;
    size_t username_len;

    LIBSSH2_SESSION *session;
    char *userauthlist;
    LIBSSH2_AGENT *agent = NULL;
    int rc;
    struct libssh2_agent_publickey *identity, *prev_identity = NULL;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "rs", &zsession, &username, &username_len) == FAILURE) {
        return;
    }

    SSH2_FETCH_NONAUTHENTICATED_SESSION(session, zsession);

    /* check what authentication methods are available */
    userauthlist = libssh2_userauth_list(session, username, username_len);

    if (userauthlist != NULL && strstr(userauthlist, "publickey") == NULL) {
        php_error_docref(NULL, E_WARNING, "\"publickey\" authentication is not supported");
        RETURN_FALSE;
    }

    /* Connect to the ssh-agent */
    agent = libssh2_agent_init(session);

    if (!agent) {
        php_error_docref(NULL, E_WARNING, "Failure initializing ssh-agent support");
        RETURN_FALSE;
    }

    if (libssh2_agent_connect(agent)) {
        php_error_docref(NULL, E_WARNING, "Failure connecting to ssh-agent");
        libssh2_agent_free(agent);
        RETURN_FALSE;
    }

    if (libssh2_agent_list_identities(agent)) {
        php_error_docref(NULL, E_WARNING, "Failure requesting identities to ssh-agent");
        libssh2_agent_disconnect(agent);
        libssh2_agent_free(agent);
        RETURN_FALSE;
    }

    while (1) {
        rc = libssh2_agent_get_identity(agent, &identity, prev_identity);

        if (rc == 1) {
            php_error_docref(NULL, E_WARNING, "Couldn't continue authentication");
            libssh2_agent_disconnect(agent);
            libssh2_agent_free(agent);
            RETURN_FALSE;
        }

        if (rc < 0) {
            php_error_docref(NULL, E_WARNING, "Failure obtaining identity from ssh-agent support");
            libssh2_agent_disconnect(agent);
            libssh2_agent_free(agent);
            RETURN_FALSE;
        }

        if (!libssh2_agent_userauth(agent, username, identity)) {
            libssh2_agent_disconnect(agent);
            libssh2_agent_free(agent);
            RETURN_TRUE;
        }
        prev_identity = identity;
    }
#else
    php_error_docref(
        NULL,
        E_WARNING,
        "Upgrade the libssh2 library (needs 1.2.3 or higher) and reinstall the ssh2 extension for ssh2 agent support");
    RETURN_FALSE;
#endif /* PHP_SSH2_AGENT_AUTH */
}
/* }}} */

/* ***********************
 * Module Housekeeping *
 *********************** */

static void php_ssh2_session_dtor(zend_resource *rsrc) {
    LIBSSH2_SESSION *session = (LIBSSH2_SESSION *) rsrc->ptr;
    php_ssh2_session_data **data = (php_ssh2_session_data **) libssh2_session_abstract(session);
    php_ssh2_session_data *session_data = *data;

    ssh2_release_call(session, [&]() {
        return libssh2_session_disconnect_ex(
            session, SSH_DISCONNECT_BY_APPLICATION, "swoole_ssh2 (https://github.com/swoole/swoole-src)", "");
    });

    // Shut down without closing so libssh2 can reclaim attached resources locally. Keeping the
    // descriptor reserved prevents another connection from reusing it while libssh2 still holds it.
    session_data->socket->shutdown(SHUT_RDWR);

    // Blocking mode retries libssh2's EAGAIN internally. The timeout makes that retry finite, and a
    // successful free invalidates the session, so its state is deliberately not restored.
    libssh2_session_set_timeout(session, PHP_SSH2_SESSION_FREE_TIMEOUT_MS);
    libssh2_session_set_blocking(session, 1);
    int rc = libssh2_session_free(session);
    if (rc != 0) {
        // The surviving session still holds session_data as its abstract pointer.
        char *error_msg = NULL;
        libssh2_session_last_error(session, &error_msg, NULL, 0);
        php_error_docref(NULL,
                         E_WARNING,
                         "Unable to free SSH2 session(%d): %s; resources retained",
                         rc,
                         error_msg ? error_msg : "Unknown error");
        // Its resource is already destroyed, so nothing can use the retained session's descriptor again.
        session_data->socket->close();
        sw_close_socket(session_data->socket->move_fd());
        return;
    }

    php_ssh2_session_data_free(session_data);
}

static void php_ssh2_listener_dtor(zend_resource *rsrc) {
    php_ssh2_listener_data *data = (php_ssh2_listener_data *) rsrc->ptr;

    if (php_ssh2_session_is_open(data->session_rsrc)) {
        ssh2_release_call(data->session, [&]() { return (libssh2_channel_forward_cancel)(data->listener); });
    }

    zend_list_delete(data->session_rsrc);
    efree(data);
}

static void php_ssh2_pkey_subsys_dtor(zend_resource *rsrc) {
    php_ssh2_pkey_subsys_data *data = (php_ssh2_pkey_subsys_data *) rsrc->ptr;

    if (php_ssh2_session_is_open(data->session_rsrc)) {
        ssh2_release_call(data->session, [&]() { return libssh2_publickey_shutdown(data->pkey); });
    }

    zend_list_delete(data->session_rsrc);
    efree(data);
}

/* {{{ PHP_MINIT_FUNCTION
 */
int php_swoole_ssh2_minit(int module_number) {
    le_ssh2_session =
        zend_register_list_destructors_ex(php_ssh2_session_dtor, NULL, PHP_SSH2_SESSION_RES_NAME, module_number);
    le_ssh2_listener =
        zend_register_list_destructors_ex(php_ssh2_listener_dtor, NULL, PHP_SSH2_LISTENER_RES_NAME, module_number);
    le_ssh2_sftp = zend_register_list_destructors_ex(php_ssh2_sftp_dtor, NULL, PHP_SSH2_SFTP_RES_NAME, module_number);
    le_ssh2_pkey_subsys = zend_register_list_destructors_ex(
        php_ssh2_pkey_subsys_dtor, NULL, PHP_SSH2_PKEY_SUBSYS_RES_NAME, module_number);

#if PHP_VERSION_ID >= 80200
    // Mirror ext/ftp's generated sensitive-parameter registration. SSH2 keeps its
    // function table hand-written, and C++ requires the lookup's void pointer to be cast.
    zend_add_parameter_attribute((zend_function *) zend_hash_str_find_ptr(CG(function_table),
                                                                          "ssh2_auth_password",
                                                                          sizeof("ssh2_auth_password") - 1),
                                 2,
                                 ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER),
                                 0);
    zend_add_parameter_attribute((zend_function *) zend_hash_str_find_ptr(CG(function_table),
                                                                          "ssh2_auth_pubkey_file",
                                                                          sizeof("ssh2_auth_pubkey_file") - 1),
                                 4,
                                 ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER),
                                 0);
    zend_add_parameter_attribute((zend_function *) zend_hash_str_find_ptr(CG(function_table),
                                                                          "ssh2_auth_pubkey",
                                                                          sizeof("ssh2_auth_pubkey") - 1),
                                 3,
                                 ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER),
                                 0);
    zend_add_parameter_attribute((zend_function *) zend_hash_str_find_ptr(CG(function_table),
                                                                          "ssh2_auth_pubkey",
                                                                          sizeof("ssh2_auth_pubkey") - 1),
                                 4,
                                 ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER),
                                 0);
    zend_add_parameter_attribute((zend_function *) zend_hash_str_find_ptr(CG(function_table),
                                                                          "ssh2_auth_hostbased_file",
                                                                          sizeof("ssh2_auth_hostbased_file") - 1),
                                 5,
                                 ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER),
                                 0);
#endif

    REGISTER_LONG_CONSTANT("SSH2_FINGERPRINT_MD5", PHP_SSH2_FINGERPRINT_MD5, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_FINGERPRINT_SHA1", PHP_SSH2_FINGERPRINT_SHA1, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_FINGERPRINT_HEX", PHP_SSH2_FINGERPRINT_HEX, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_FINGERPRINT_RAW", PHP_SSH2_FINGERPRINT_RAW, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_FINGERPRINT_SHA256", PHP_SSH2_FINGERPRINT_SHA256, CONST_CS | CONST_PERSISTENT);

    REGISTER_LONG_CONSTANT("SSH2_HOSTKEY_TYPE_UNKNOWN", LIBSSH2_HOSTKEY_TYPE_UNKNOWN, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_HOSTKEY_TYPE_RSA", LIBSSH2_HOSTKEY_TYPE_RSA, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_HOSTKEY_TYPE_DSS", LIBSSH2_HOSTKEY_TYPE_DSS, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_HOSTKEY_TYPE_ECDSA_256", LIBSSH2_HOSTKEY_TYPE_ECDSA_256, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_HOSTKEY_TYPE_ECDSA_384", LIBSSH2_HOSTKEY_TYPE_ECDSA_384, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_HOSTKEY_TYPE_ECDSA_521", LIBSSH2_HOSTKEY_TYPE_ECDSA_521, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_HOSTKEY_TYPE_ED25519", LIBSSH2_HOSTKEY_TYPE_ED25519, CONST_CS | CONST_PERSISTENT);

    REGISTER_LONG_CONSTANT("SSH2_TERM_UNIT_CHARS", PHP_SSH2_TERM_UNIT_CHARS, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_TERM_UNIT_PIXELS", PHP_SSH2_TERM_UNIT_PIXELS, CONST_CS | CONST_PERSISTENT);

    REGISTER_STRING_CONSTANT("SSH2_DEFAULT_TERMINAL", PHP_SSH2_DEFAULT_TERMINAL, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_DEFAULT_TERM_WIDTH", PHP_SSH2_DEFAULT_TERM_WIDTH, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_DEFAULT_TERM_HEIGHT", PHP_SSH2_DEFAULT_TERM_HEIGHT, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_DEFAULT_TERM_UNIT", PHP_SSH2_DEFAULT_TERM_UNIT, CONST_CS | CONST_PERSISTENT);

    REGISTER_LONG_CONSTANT("SSH2_STREAM_STDIO", 0, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_STREAM_STDERR", SSH_EXTENDED_DATA_STDERR, CONST_CS | CONST_PERSISTENT);

    /* events/revents */
    REGISTER_LONG_CONSTANT("SSH2_POLLIN", LIBSSH2_POLLFD_POLLIN, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_POLLEXT", LIBSSH2_POLLFD_POLLEXT, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_POLLOUT", LIBSSH2_POLLFD_POLLOUT, CONST_CS | CONST_PERSISTENT);

    /* revents only */
    REGISTER_LONG_CONSTANT("SSH2_POLLERR", LIBSSH2_POLLFD_POLLERR, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_POLLHUP", LIBSSH2_POLLFD_POLLHUP, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_POLLNVAL", LIBSSH2_POLLFD_POLLNVAL, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_POLL_SESSION_CLOSED", LIBSSH2_POLLFD_SESSION_CLOSED, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_POLL_CHANNEL_CLOSED", LIBSSH2_POLLFD_CHANNEL_CLOSED, CONST_CS | CONST_PERSISTENT);
    REGISTER_LONG_CONSTANT("SSH2_POLL_LISTENER_CLOSED", LIBSSH2_POLLFD_LISTENER_CLOSED, CONST_CS | CONST_PERSISTENT);

    return (php_register_url_stream_wrapper("ssh2.shell", &php_ssh2_stream_wrapper_shell) == SUCCESS &&
            php_register_url_stream_wrapper("ssh2.exec", &php_ssh2_stream_wrapper_exec) == SUCCESS &&
            php_register_url_stream_wrapper("ssh2.tunnel", &php_ssh2_stream_wrapper_tunnel) == SUCCESS &&
            php_register_url_stream_wrapper("ssh2.scp", &php_ssh2_stream_wrapper_scp) == SUCCESS &&
            php_register_url_stream_wrapper("ssh2.sftp", &php_ssh2_sftp_wrapper) == SUCCESS)
               ? SUCCESS
               : FAILURE;
}
/* }}} */

int php_swoole_ssh2_mshutdown() {
    return (php_unregister_url_stream_wrapper("ssh2.shell") == SUCCESS &&
            php_unregister_url_stream_wrapper("ssh2.exec") == SUCCESS &&
            php_unregister_url_stream_wrapper("ssh2.tunnel") == SUCCESS &&
            php_unregister_url_stream_wrapper("ssh2.scp") == SUCCESS &&
            php_unregister_url_stream_wrapper("ssh2.sftp") == SUCCESS)
               ? SUCCESS
               : FAILURE;
}

void php_swoole_ssh2_minfo() {
    php_info_print_table_row(2, "SSH2 support", "enabled");
    php_info_print_table_row(2, "libssh2 banner", LIBSSH2_SSH_BANNER);
}
