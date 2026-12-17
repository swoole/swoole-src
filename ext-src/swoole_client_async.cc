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

#include "php_swoole_client.h"
#include "swoole_mqtt.h"

BEGIN_EXTERN_C()
#include "stubs/php_swoole_client_async_arginfo.h"
END_EXTERN_C()

#include "ext/standard/basic_functions.h"

using swoole::SocketType;
using swoole::network::Address;
using swoole::network::Client;
using swoole::network::Socket;
using zend::known_strings;

static PHP_METHOD(swoole_client_async, __construct);
static PHP_METHOD(swoole_client_async, __destruct);
static PHP_METHOD(swoole_client_async, connect);
static PHP_METHOD(swoole_client_async, sleep);
static PHP_METHOD(swoole_client_async, wakeup);
static PHP_METHOD(swoole_client_async, enableSSL);
static PHP_METHOD(swoole_client_async, isConnected);
static PHP_METHOD(swoole_client_async, close);
static PHP_METHOD(swoole_client_async, on);

enum AsyncClientCallbackType {
    CLIENT_CB_onConnect = 1,
    CLIENT_CB_onReceive,
    CLIENT_CB_onClose,
    CLIENT_CB_onError,
    CLIENT_CB_onBufferFull,
    CLIENT_CB_onBufferEmpty,
    CLIENT_CB_onSSLReady,
};

static void client_onConnect(Client *cli);
static void client_onReceive(const Client *cli, const char *data, size_t length);
static void client_onClose(Client *cli);
static void client_onError(Client *cli);
static void client_onBufferFull(Client *cli);
static void client_onBufferEmpty(Client *cli);

zend_class_entry *swoole_client_async_ce;
static zend_object_handlers swoole_client_async_handlers;

void php_swoole_client_async_free_object(const ClientObject *client_obj) {
    if (client_obj->async->onConnect) {
        sw_callable_free(client_obj->async->onConnect);
    }
    if (client_obj->async->onReceive) {
        sw_callable_free(client_obj->async->onReceive);
    }
    if (client_obj->async->onClose) {
        sw_callable_free(client_obj->async->onClose);
    }
    if (client_obj->async->onError) {
        sw_callable_free(client_obj->async->onError);
    }
    if (client_obj->async->onBufferFull) {
        sw_callable_free(client_obj->async->onBufferFull);
    }
    if (client_obj->async->onBufferEmpty) {
        sw_callable_free(client_obj->async->onBufferEmpty);
    }
    if (client_obj->async->onSSLReady) {
        sw_callable_free(client_obj->async->onSSLReady);
    }
    delete client_obj->async;
}

static sw_inline void client_execute_callback(zval *zobject, AsyncClientCallbackType type, bool optional = false) {
    auto client_obj = php_swoole_client_fetch_object(zobject);
    const char *callback_name;
    zend::Callable *cb;

    switch (type) {
    case CLIENT_CB_onConnect:
        callback_name = "onConnect";
        cb = client_obj->async->onConnect;
        break;
    case CLIENT_CB_onError:
        callback_name = "onError";
        cb = client_obj->async->onError;
        break;
    case CLIENT_CB_onClose:
        callback_name = "onClose";
        cb = client_obj->async->onClose;
        break;
    case CLIENT_CB_onBufferFull:
        callback_name = "onBufferFull";
        cb = client_obj->async->onBufferFull;
        break;
    case CLIENT_CB_onBufferEmpty:
        callback_name = "onBufferEmpty";
        cb = client_obj->async->onBufferEmpty;
        break;
    case CLIENT_CB_onSSLReady:
        callback_name = "onSSLReady";
        cb = client_obj->async->onSSLReady;
        break;
    default:
        php_swoole_fatal_error(E_WARNING, "unknown async client callback type[%d]", type);
        return;
    }

    if (!cb) {
        if (!optional) {
            php_swoole_fatal_error(E_WARNING, "%s has no %s callback", SW_Z_OBJCE_NAME_VAL_P(zobject), callback_name);
        }
        return;
    }

    if (UNEXPECTED(sw_zend_call_function_ex2(nullptr, cb->ptr(), 1, zobject, nullptr) != SUCCESS)) {
        php_swoole_fatal_error(E_WARNING, "%s->%s handler error", SW_Z_OBJCE_NAME_VAL_P(zobject), callback_name);
    }
}

static void client_release(zval *zobject, Client *cli) {
    php_swoole_client_free(zobject, cli);
    // The fd is closed, do not leave a stale number that may be reused by another socket.
    zend::object_set(zobject, known_strings.Sock, -1);
}

static sw_inline void client_execute_callback_and_dtor(Client *cli, zval *zobject, AsyncClientCallbackType type) {
    // Transfer the connection's reference out of AsyncClientObject before releasing its storage.
    zval object = *zobject;
    // A close() issued from the callback must not release the client a second time.
    cli->closed = true;
    // The onClose/onError callbacks are optional for datagram clients.
    client_execute_callback(&object, type, true);
    client_release(&object, cli);
    zval_ptr_dtor(&object);
}

// clang-format off
static const zend_function_entry swoole_client_async_methods[] = {
    PHP_ME(swoole_client_async, __construct, arginfo_class_Swoole_Async_Client___construct, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_client_async, __destruct, arginfo_class_Swoole_Async_Client___destruct, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_client_async, connect, arginfo_class_Swoole_Async_Client_connect, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_client_async, sleep, arginfo_class_Swoole_Async_Client_sleep, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_client_async, wakeup, arginfo_class_Swoole_Async_Client_wakeup, ZEND_ACC_PUBLIC)
    PHP_MALIAS(swoole_client_async, pause, sleep, arginfo_class_Swoole_Async_Client_sleep, ZEND_ACC_PUBLIC)
    PHP_MALIAS(swoole_client_async, resume, wakeup, arginfo_class_Swoole_Async_Client_wakeup, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_client_async, enableSSL, arginfo_class_Swoole_Async_Client_enableSSL, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_client_async, isConnected, arginfo_class_Swoole_Async_Client_isConnected, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_client_async, close, arginfo_class_Swoole_Async_Client_close, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_client_async, on, arginfo_class_Swoole_Async_Client_on, ZEND_ACC_PUBLIC)
    PHP_FE_END
};
// clang-format on

void php_swoole_client_async_minit(int module_number) {
    SW_INIT_CLASS_ENTRY_EX(
        swoole_client_async, "Swoole\\Async\\Client", nullptr, swoole_client_async_methods, swoole_client);
    SW_SET_CLASS_NOT_SERIALIZABLE(swoole_client_async);
    SW_SET_CLASS_CLONEABLE(swoole_client_async, sw_zend_class_clone_deny);
    SW_SET_CLASS_UNSET_PROPERTY_HANDLER(swoole_client_async, sw_zend_class_unset_property_deny);

    zend_declare_property_null(swoole_client_async_ce, ZEND_STRL("onConnect"), ZEND_ACC_PRIVATE);
    zend_declare_property_null(swoole_client_async_ce, ZEND_STRL("onError"), ZEND_ACC_PRIVATE);
    zend_declare_property_null(swoole_client_async_ce, ZEND_STRL("onReceive"), ZEND_ACC_PRIVATE);
    zend_declare_property_null(swoole_client_async_ce, ZEND_STRL("onClose"), ZEND_ACC_PRIVATE);
    zend_declare_property_null(swoole_client_async_ce, ZEND_STRL("onBufferFull"), ZEND_ACC_PRIVATE);
    zend_declare_property_null(swoole_client_async_ce, ZEND_STRL("onBufferEmpty"), ZEND_ACC_PRIVATE);
    zend_declare_property_null(swoole_client_async_ce, ZEND_STRL("onSSLReady"), ZEND_ACC_PRIVATE);
}

static void client_onReceive(const Client *cli, const char *data, size_t length) {
    auto zobject = static_cast<zval *>(cli->object);
    auto client_obj = php_swoole_client_fetch_object(zobject);
    zend_fcall_info_cache *fci_cache = client_obj->async->onReceive->ptr();
    zval args[2];

    args[0] = *zobject;
    ZVAL_STRINGL(&args[1], data, length);

    if (UNEXPECTED(sw_zend_call_function_ex2(nullptr, fci_cache, 2, args, nullptr) != SUCCESS)) {
        php_swoole_fatal_error(E_WARNING, "%s->onReceive handler error", SW_Z_OBJCE_NAME_VAL_P(zobject));
    }

    zval_ptr_dtor(&args[1]);
}

static void client_onConnect(Client *cli) {
    auto zobject = static_cast<zval *>(cli->object);
    if (cli->ssl_wait_handshake) {
        cli->ssl_wait_handshake = false;
        client_execute_callback(zobject, CLIENT_CB_onSSLReady);
        return;
    }
    client_execute_callback(zobject, CLIENT_CB_onConnect);
}

static void client_onClose(Client *cli) {
    auto zobject = static_cast<zval *>(cli->object);
    client_execute_callback_and_dtor(cli, zobject, CLIENT_CB_onClose);
}

static void client_onError(Client *cli) {
    auto zobject = static_cast<zval *>(cli->object);
    zend::object_update(zobject, known_strings.ErrCode, sw_socket_public_error(swoole_get_last_error()));
    client_execute_callback_and_dtor(cli, zobject, CLIENT_CB_onError);
}

static void client_onBufferFull(Client *cli) {
    auto zobject = static_cast<zval *>(cli->object);
    client_execute_callback(zobject, CLIENT_CB_onBufferFull);
}

static void client_onBufferEmpty(Client *cli) {
    auto zobject = static_cast<zval *>(cli->object);
    client_execute_callback(zobject, CLIENT_CB_onBufferEmpty);
}

static PHP_METHOD(swoole_client_async, __construct) {
    zend_long type = 0;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "l", &type) == FAILURE) {
        zend_throw_error(nullptr, "socket type param is required");
        RETURN_FALSE;
    }

    int client_type = php_swoole_client_get_type(type);
    if (client_type < SW_SOCK_TCP || client_type > SW_SOCK_UNIX_DGRAM) {
        const char *space, *class_name = get_active_class_name(&space);
        zend_type_error("%s%s%s() expects parameter %d to be client type, unknown type " ZEND_LONG_FMT " given",
                        class_name,
                        space,
                        get_active_function_name(),
                        1,
                        type);
        RETURN_FALSE;
    }

    php_swoole_check_reactor();

    zend::object_set(ZEND_THIS, known_strings.Type, type);
    RETURN_TRUE;
}

static PHP_METHOD(swoole_client_async, __destruct) {
    ZEND_PARSE_PARAMETERS_NONE();

    SW_PREVENT_USER_DESTRUCT();

    auto cli = php_swoole_client_get_cli(ZEND_THIS);
    if (!cli) {
        return;
    }
    if (!cli->closed) {
        cli->close();
        // The onClose callback releases the client, the pointer must not be used again.
        cli = php_swoole_client_get_cli(ZEND_THIS);
        if (!cli) {
            return;
        }
    }
    php_swoole_client_free(ZEND_THIS, cli);
}

static Client *php_swoole_client_async_new(zval *zobject, int port) {
    zval *ztype = zend::object_get_not_null(zobject, known_strings.Type);
    if (ztype == nullptr) {
        php_swoole_fatal_error(E_ERROR, "failed to get client type");
        return nullptr;
    }

    long type = Z_LVAL_P(ztype);
    int client_type = php_swoole_client_get_type(type);
    if (Socket::is_tcp(static_cast<SocketType>(client_type)) && !Address::verify_port(port, true)) {
        php_swoole_fatal_error(E_WARNING, "The port is invalid");
        swoole_set_last_error(SW_ERROR_INVALID_PARAMS);
        return nullptr;
    }

    auto *cli = new Client(php_swoole_client_get_type(type), true);
    if (!cli->ready()) {
        const int error = sw_errno();
        php_swoole_error_ex(E_WARNING, error, "failed to create client. Error: %s[%d]", swoole_strerror(error), error);
        zend::object_update(zobject, known_strings.ErrCode, sw_socket_public_error(error));
        delete cli;
        return nullptr;
    }

    zend::object_set(zobject, known_strings.Sock, cli->socket->fd);

    if (type & SW_SOCK_SSL) {
        cli->enable_ssl_encrypt();
    }

    return cli;
}

static PHP_METHOD(swoole_client_async, connect) {
    char *host;
    size_t host_len;
    zend_long port = 0;
    double timeout = SW_CLIENT_CONNECT_TIMEOUT;
    zend_long sock_flag = 0;

    ZEND_PARSE_PARAMETERS_START(1, 4)
    Z_PARAM_STRING(host, host_len)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(port)
    Z_PARAM_DOUBLE(timeout)
    Z_PARAM_LONG(sock_flag)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (host_len == 0) {
        php_swoole_fatal_error(E_WARNING, "The host is empty");
        RETURN_FALSE;
    }

    auto client_obj = php_swoole_client_fetch_object(ZEND_THIS);
    if (client_obj->cli) {
        php_swoole_fatal_error(E_WARNING, "connection to the server has already been established");
        RETURN_FALSE;
    }

    if (!client_obj->async) {
        php_swoole_fatal_error(E_WARNING, "async client is not initialized");
        RETURN_FALSE;
    }

    auto cli = php_swoole_client_async_new(ZEND_THIS, port);
    if (cli == nullptr) {
        RETURN_FALSE;
    }

    // From here on the object owns the client, so every early return releases it through client_release().
    client_obj->cli = cli;

    zval *zset = zend::object_get(ZEND_THIS, known_strings.Setting);
    if (zset && ZVAL_IS_ARRAY(zset)) {
        if (!php_swoole_client_check_setting(cli, zset)) {
            client_release(ZEND_THIS, cli);
            RETURN_THROWS();
        }
    }
    const char *missing = nullptr;
    if (!client_obj->async->onReceive) {
        missing = "onReceive";
    } else if (cli->get_socket()->is_stream()) {
        if (!client_obj->async->onConnect) {
            missing = "onConnect";
        } else if (!client_obj->async->onError) {
            missing = "onError";
        } else if (!client_obj->async->onClose) {
            missing = "onClose";
        }
    }
    if (missing) {
        client_release(ZEND_THIS, cli);
        php_swoole_fatal_error(E_ERROR, "no '%s' callback function", missing);
        RETURN_FALSE;
    }
    if (cli->get_socket()->is_stream()) {
        cli->onConnect = client_onConnect;
        cli->onClose = client_onClose;
        cli->onError = client_onError;
        cli->onReceive = client_onReceive;
        if (client_obj->async->onBufferFull) {
            cli->onBufferFull = client_onBufferFull;
        }
        if (client_obj->async->onBufferEmpty) {
            cli->onBufferEmpty = client_onBufferEmpty;
        }
    } else {
        if (client_obj->async->onConnect) {
            cli->onConnect = client_onConnect;
        }
        // Always installed: it releases the client and the object's reference when the user closes it.
        cli->onClose = client_onClose;
        if (client_obj->async->onError) {
            cli->onError = client_onError;
        }
        cli->onReceive = client_onReceive;
    }

    client_obj->async->_zobject = *ZEND_THIS;
    cli->object = &client_obj->async->_zobject;
    zval_addref_p(ZEND_THIS);

    // nonblock async
    if (cli->connect(host, port, timeout, sock_flag) < 0) {
        const int saved_errno = sw_errno();
        const int error = saved_errno ? saved_errno : swoole_get_last_error();
        // If onError ran, the client has already been released; otherwise nobody was notified.
        auto _cli = php_swoole_client_get_cli(ZEND_THIS);
        const bool warn = saved_errno || error == SW_ERROR_DNSLOOKUP_RESOLVE_FAILED || _cli;
        if (_cli) {
            client_release(ZEND_THIS, _cli);
            zval_delref_p(ZEND_THIS);
        }
        zend::object_update(ZEND_THIS, known_strings.ErrCode, sw_socket_public_error(error));
        // Warn last: an error handler may call close(), so the client must be released already.
        if (warn) {
            if (saved_errno) {
                php_swoole_error_ex(E_WARNING,
                                    saved_errno,
                                    "connect to server[%s:%d] failed. Error: %s[%d]",
                                    host,
                                    (int) port,
                                    swoole_strerror(saved_errno),
                                    saved_errno);
            } else {
                php_swoole_error(E_WARNING,
                                 "connect to server[%s:%d] failed. Error: %s[%d]",
                                 host,
                                 (int) port,
                                 swoole_strerror(error),
                                 error);
            }
        }
        RETURN_FALSE;
    }
    RETURN_TRUE;
}

static PHP_METHOD(swoole_client_async, isConnected) {
    ZEND_PARSE_PARAMETERS_NONE();

    auto cli = php_swoole_client_get_cli(ZEND_THIS);
    if (!cli) {
        RETURN_FALSE;
    }
    if (!cli->socket) {
        RETURN_FALSE;
    }
    RETURN_BOOL(cli->active);
}

static PHP_METHOD(swoole_client_async, close) {
    auto cli = php_swoole_client_get_cli(ZEND_THIS);
    if (!cli) {
        php_swoole_fatal_error(E_WARNING, "client is not connected to the server");
        RETURN_FALSE;
    }

    // closed is also set while onClose/onError run, which release the client themselves.
    if (cli->closed) {
        RETURN_FALSE;
    }

    const bool pending = !cli->active;
    const int result = cli->close();
    if (result == 0 && pending) {
        client_release(ZEND_THIS, cli);
        zval_delref_p(ZEND_THIS);
    }

    SW_CHECK_RETURN(result);
}

static PHP_METHOD(swoole_client_async, on) {
    char *cb_name;
    size_t cb_name_len;
    zval *zcallback;

    if (zend_parse_parameters(ZEND_NUM_ARGS(), "sz", &cb_name, &cb_name_len, &zcallback) == FAILURE) {
        RETURN_FALSE;
    }

    auto client_obj = php_swoole_client_fetch_object(ZEND_THIS);
    auto cb = sw_callable_create(zcallback);
    if (!cb) {
        RETURN_FALSE;
    }

    if (!client_obj->async) {
        client_obj->async = new AsyncClientObject();
    }

    auto is_event = [cb_name, cb_name_len](const char *name) {
        return cb_name_len == strlen(name) && strcasecmp(name, cb_name) == 0;
    };

    if (is_event("connect")) {
        zend_update_property(swoole_client_async_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("onConnect"), zcallback);
        if (client_obj->async->onConnect) {
            sw_callable_free(client_obj->async->onConnect);
        }
        client_obj->async->onConnect = cb;
    } else if (is_event("receive")) {
        zend_update_property(swoole_client_async_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("onReceive"), zcallback);
        if (client_obj->async->onReceive) {
            sw_callable_free(client_obj->async->onReceive);
        }
        client_obj->async->onReceive = cb;
    } else if (is_event("close")) {
        zend_update_property(swoole_client_async_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("onClose"), zcallback);
        if (client_obj->async->onClose) {
            sw_callable_free(client_obj->async->onClose);
        }
        client_obj->async->onClose = cb;
    } else if (is_event("error")) {
        zend_update_property(swoole_client_async_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("onError"), zcallback);
        if (client_obj->async->onError) {
            sw_callable_free(client_obj->async->onError);
        }
        client_obj->async->onError = cb;
    } else if (is_event("bufferFull")) {
        zend_update_property(swoole_client_async_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("onBufferFull"), zcallback);
        if (client_obj->async->onBufferFull) {
            sw_callable_free(client_obj->async->onBufferFull);
        }
        client_obj->async->onBufferFull = cb;
        // The core callback is normally bound by connect(), bind it here if the client is already connected.
        if (client_obj->cli && client_obj->cli->socket && client_obj->cli->get_socket()->is_stream()) {
            auto cli = client_obj->cli;
            cli->onBufferFull = client_onBufferFull;
            if (cli->buffer_high_watermark == 0) {
                cli->buffer_high_watermark = cli->socket->buffer_size * 0.8;
            }
        }
    } else if (is_event("bufferEmpty")) {
        zend_update_property(swoole_client_async_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("onBufferEmpty"), zcallback);
        if (client_obj->async->onBufferEmpty) {
            sw_callable_free(client_obj->async->onBufferEmpty);
        }
        client_obj->async->onBufferEmpty = cb;
        if (client_obj->cli && client_obj->cli->socket && client_obj->cli->get_socket()->is_stream()) {
            client_obj->cli->onBufferEmpty = client_onBufferEmpty;
        }
    } else {
        php_swoole_fatal_error(E_WARNING, "Unknown event callback type name '%s'", cb_name);
        sw_callable_free(cb);
        RETURN_FALSE;
    }
    RETURN_TRUE;
}

static PHP_METHOD(swoole_client_async, sleep) {
    ZEND_PARSE_PARAMETERS_NONE();

    Client *cli = php_swoole_client_get_cli_safe(ZEND_THIS);
    if (!cli) {
        RETURN_FALSE;
    }
    SW_CHECK_RETURN(cli->sleep());
}

static PHP_METHOD(swoole_client_async, wakeup) {
    ZEND_PARSE_PARAMETERS_NONE();

    Client *cli = php_swoole_client_get_cli_safe(ZEND_THIS);
    if (!cli) {
        RETURN_FALSE;
    }
    SW_CHECK_RETURN(cli->wakeup());
}

static PHP_METHOD(swoole_client_async, enableSSL) {
    zval *zcallback = nullptr;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_ZVAL(zcallback)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (zcallback == nullptr) {
        zend_throw_exception(swoole_exception_ce, "require `onSslReady` callback", SW_ERROR_INVALID_PARAMS);
        RETURN_FALSE;
    }

    Client *cli = php_swoole_client_get_cli_safe(ZEND_THIS);
    if (!cli) {
        RETURN_FALSE;
    }
    auto cb = sw_callable_create(zcallback);
    if (!cb) {
        RETURN_FALSE;
    }

    if (!php_swoole_client_enable_ssl_encryption(cli, ZEND_THIS)) {
        sw_callable_free(cb);
        RETURN_FALSE;
    }

    auto client_obj = php_swoole_client_fetch_object(ZEND_THIS);
    if (!client_obj->async) {
        client_obj->async = new AsyncClientObject();
    }
    if (swoole_event_set(cli->socket, SW_EVENT_WRITE) < 0) {
        sw_callable_free(cb);
        RETURN_FALSE;
    }

    if (client_obj->async->onSSLReady) {
        sw_callable_free(client_obj->async->onSSLReady);
    }

    zend_update_property(swoole_client_async_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("onSSLReady"), zcallback);
    client_obj->async->onSSLReady = cb;
    cli->ssl_wait_handshake = true;
    cli->socket->ssl_state = SW_SSL_STATE_WAIT_STREAM;

    RETURN_TRUE;
}
