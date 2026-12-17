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
  | Author: NathanFreeman  <mariasocute@163.com>                         |
  +----------------------------------------------------------------------+
 */
#include "php_swoole_http_server.h"

BEGIN_EXTERN_C()
#include "stubs/php_swoole_http_cookie_arginfo.h"
END_EXTERN_C()

using HttpCookie = swoole::http::Cookie;
using zend::known_strings;

static constexpr char illegal_cookie_character_print[] =
    "\",\", \";\", \" \", \"\\t\", \"\\r\", \"\\n\", \"\\013\", or \"\\014\"";
static constexpr char illegal_cookie_name_characters[] = "=,; \t\r\n\013\014";
static constexpr const char *illegal_cookie_characters = illegal_cookie_name_characters + 1;

static constexpr zend_long maxValidSeconds = 253402300800;

zend_class_entry *swoole_http_cookie_ce;
static zend_object_handlers swoole_http_cookie_handlers;

struct HttpCookieObject {
    HttpCookie *cookie;
    zend_object std;
};

static sw_inline HttpCookieObject *php_swoole_http_cookie_fetch_object(zend_object *obj) {
    return reinterpret_cast<HttpCookieObject *>(reinterpret_cast<char *>(obj) - swoole_http_cookie_handlers.offset);
}

static HttpCookie *php_swoole_http_get_cookie(const zval *zobject) {
    return php_swoole_http_cookie_fetch_object(Z_OBJ_P(zobject))->cookie;
}

HttpCookie *php_swoole_http_get_cooke_safety(const zval *zobject) {
    HttpCookie *cookie = php_swoole_http_get_cookie(zobject);
    if (!cookie) {
        swoole_set_last_error(SW_ERROR_HTTP_COOKIE_UNAVAILABLE);
        return nullptr;
    }
    return cookie;
}

void php_swoole_http_response_set_cookie(const zval *zobject, HttpCookie *cookie) {
    php_swoole_http_cookie_fetch_object(Z_OBJ_P(zobject))->cookie = cookie;
}

static zend_object *php_swoole_http_cookie_create_object(zend_class_entry *ce) {
    auto *httpCookieObject = static_cast<HttpCookieObject *>(zend_object_alloc(sizeof(HttpCookieObject), ce));
    zend_object_std_init(&httpCookieObject->std, ce);
    object_properties_init(&httpCookieObject->std, ce);
    httpCookieObject->std.handlers = &swoole_http_cookie_handlers;
    return &httpCookieObject->std;
}

static void php_swoole_http_cookie_free_object(zend_object *object) {
    auto *httpCookieObject = php_swoole_http_cookie_fetch_object(object);
    delete httpCookieObject->cookie;
    zend_object_std_dtor(object);
}

SW_EXTERN_C_BEGIN
static PHP_METHOD(swoole_http_cookie, __construct);
static PHP_METHOD(swoole_http_cookie, withName);
static PHP_METHOD(swoole_http_cookie, withValue);
static PHP_METHOD(swoole_http_cookie, withExpires);
static PHP_METHOD(swoole_http_cookie, withPath);
static PHP_METHOD(swoole_http_cookie, withDomain);
static PHP_METHOD(swoole_http_cookie, withSecure);
static PHP_METHOD(swoole_http_cookie, withHttpOnly);
static PHP_METHOD(swoole_http_cookie, withSameSite);
static PHP_METHOD(swoole_http_cookie, withPriority);
static PHP_METHOD(swoole_http_cookie, withPartitioned);
static PHP_METHOD(swoole_http_cookie, toArray);
static PHP_METHOD(swoole_http_cookie, toString);
static PHP_METHOD(swoole_http_cookie, reset);
SW_EXTERN_C_END

// clang-format off
const zend_function_entry swoole_http_cookie_methods[] =
{
    PHP_ME(swoole_http_cookie, __construct,      arginfo_class_Swoole_Http_Cookie___construct,        ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, withName,         arginfo_class_Swoole_Http_Cookie_withName,           ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, withValue,        arginfo_class_Swoole_Http_Cookie_withValue,          ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, withExpires,      arginfo_class_Swoole_Http_Cookie_withExpires,        ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, withPath,         arginfo_class_Swoole_Http_Cookie_withPath,           ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, withDomain,       arginfo_class_Swoole_Http_Cookie_withDomain,         ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, withSecure,       arginfo_class_Swoole_Http_Cookie_withSecure,         ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, withHttpOnly,     arginfo_class_Swoole_Http_Cookie_withHttpOnly,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, withSameSite,     arginfo_class_Swoole_Http_Cookie_withSameSite,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, withPriority,     arginfo_class_Swoole_Http_Cookie_withPriority,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, withPartitioned,  arginfo_class_Swoole_Http_Cookie_withPartitioned,    ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, toString,         arginfo_class_Swoole_Http_Cookie_toString,           ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, toArray,          arginfo_class_Swoole_Http_Cookie_toArray,            ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_cookie, reset,            arginfo_class_Swoole_Http_Cookie_reset,              ZEND_ACC_PUBLIC)
    PHP_FE_END
};
// clang-format on

void php_swoole_http_cookie_minit(int module_number) {
    SW_INIT_CLASS_ENTRY(swoole_http_cookie, "Swoole\\Http\\Cookie", nullptr, swoole_http_cookie_methods);
    SW_SET_CLASS_NOT_SERIALIZABLE(swoole_http_cookie);
    SW_SET_CLASS_CLONEABLE(swoole_http_cookie, sw_zend_class_clone_deny);
    SW_SET_CLASS_UNSET_PROPERTY_HANDLER(swoole_http_cookie, sw_zend_class_unset_property_deny);
    SW_SET_CLASS_CUSTOM_OBJECT(swoole_http_cookie,
                               php_swoole_http_cookie_create_object,
                               php_swoole_http_cookie_free_object,
                               HttpCookieObject,
                               std);
}

static inline void http_cookie_set_string(zend_string *&field, zend_string *value) {
    zend_string *previous = field;
    field = value && ZSTR_LEN(value) > 0 ? zend_string_copy(value) : nullptr;
    if (previous) {
        zend_string_release(previous);
    }
}

HttpCookie *HttpCookie::withName(zend_string *_name) {
    http_cookie_set_string(name, _name);
    return this;
}

HttpCookie *HttpCookie::withValue(zend_string *_value) {
    http_cookie_set_string(value, _value);
    return this;
}

HttpCookie *HttpCookie::withDomain(zend_string *_domain) {
    http_cookie_set_string(domain, _domain);
    return this;
}

HttpCookie *HttpCookie::withPath(zend_string *_path) {
    http_cookie_set_string(path, _path);
    return this;
}

HttpCookie *HttpCookie::withSameSite(zend_string *_sameSite) {
    http_cookie_set_string(sameSite, _sameSite);
    return this;
}

HttpCookie *HttpCookie::withPriority(zend_string *_priority) {
    http_cookie_set_string(priority, _priority);
    return this;
}

HttpCookie *HttpCookie::withExpires(zend_long _expires) {
    expires = _expires;
    return this;
}

HttpCookie *HttpCookie::withSecure(zend_bool _secure) {
    secure = _secure;
    return this;
}

HttpCookie *HttpCookie::withHttpOnly(zend_bool _httpOnly) {
    httpOnly = _httpOnly;
    return this;
}

HttpCookie *HttpCookie::withPartitioned(zend_bool _partitioned) {
    partitioned = _partitioned;
    return this;
}

zend_string *HttpCookie::toString() {
    // Serialization owns its scratch buffer. Failed validation must preserve all configured fields,
    // including for native callers such as Http\Response::cookie().
    smart_str buffer = {};
    ON_SCOPE_EXIT {
        smart_str_free(&buffer);
    };
    zend_string *date = nullptr;
    if (name == nullptr || ZSTR_LEN(name) == 0) {
        php_swoole_error(E_WARNING, "The name cannot be empty");
        return nullptr;
    }

    if (strpbrk(ZSTR_VAL(name), illegal_cookie_name_characters) != nullptr) {
        php_swoole_error(E_WARNING, "The name cannot contain \"=\", %s", illegal_cookie_character_print);
        return nullptr;
    }

    smart_str_append(&buffer, name);

    if (!value) {
        smart_str_appends(&buffer, "=deleted; expires=");

        date = php_format_date(ZEND_STRL("D, d-M-Y H:i:s T"), 1, 0);
        smart_str_append(&buffer, date);
        smart_str_appends(&buffer, "; Max-Age=0");
        zend_string_free(date);
    } else {
        if (!encode_ && strpbrk(ZSTR_VAL(value), illegal_cookie_characters) != nullptr) {
            php_swoole_error(E_WARNING, "The value cannot contain %s", illegal_cookie_character_print);
            return nullptr;
        }

        smart_str_appendc(&buffer, '=');

        if (encode_) {
            zend_string *encoded_value = php_url_encode(ZSTR_VAL(value), ZSTR_LEN(value));
            smart_str_append(&buffer, encoded_value);
            zend_string_free(encoded_value);
        } else {
            smart_str_append(&buffer, value);
        }

        if (expires > 0) {
            if (expires >= maxValidSeconds) {
                php_swoole_error(E_WARNING, "The expires cannot have a year greater than 9999");
                return nullptr;
            }
            smart_str_appends(&buffer, "; expires=");
            date = php_format_date(ZEND_STRL("D, d-M-Y H:i:s T"), expires, 0);
            smart_str_append(&buffer, date);
            smart_str_appends(&buffer, "; Max-Age=");

            double diff = difftime(expires, php_time());
            smart_str_append_long(&buffer, (zend_long) (diff >= 0 ? diff : 0));
            zend_string_free(date);
        }
    }

    if (path && ZSTR_LEN(path) > 0) {
        if (strpbrk(ZSTR_VAL(path), illegal_cookie_characters) != nullptr) {
            php_swoole_error(E_WARNING, "The path option cannot contain %s", illegal_cookie_character_print);
            return nullptr;
        }
        smart_str_appends(&buffer, "; path=");
        smart_str_append(&buffer, path);
    }

    if (domain && ZSTR_LEN(domain) > 0) {
        if (strpbrk(ZSTR_VAL(domain), illegal_cookie_characters) != nullptr) {
            php_swoole_error(E_WARNING, "The domain option cannot contain %s", illegal_cookie_character_print);
            return nullptr;
        }
        smart_str_appends(&buffer, "; domain=");
        smart_str_append(&buffer, domain);
    }

    if (secure) {
        smart_str_appends(&buffer, "; secure");
    }

    if (httpOnly) {
        smart_str_appends(&buffer, "; HttpOnly");
    }

    if (sameSite && ZSTR_LEN(sameSite) > 0) {
        smart_str_appends(&buffer, "; SameSite=");
        smart_str_append(&buffer, sameSite);
    }

    if (priority && ZSTR_LEN(priority) > 0) {
        smart_str_appends(&buffer, "; Priority=");
        smart_str_append(&buffer, priority);
    }

    if (partitioned) {
        smart_str_appends(&buffer, "; Partitioned");
    }

    return smart_str_extract(&buffer);
}

void HttpCookie::reset() {
    expires = 0;
    secure = false;
    httpOnly = false;
    partitioned = false;
    encode_ = true;

    http_cookie_set_string(name, nullptr);
    http_cookie_set_string(value, nullptr);
    http_cookie_set_string(path, nullptr);
    http_cookie_set_string(domain, nullptr);
    http_cookie_set_string(sameSite, nullptr);
    http_cookie_set_string(priority, nullptr);
}

void HttpCookie::toArray(zval *return_value) const {
    array_init(return_value);

    const auto add_string = [return_value](zend_string *key, zend_string *value) {
        zend::array_set(return_value, key, value ? value : ZSTR_EMPTY_ALLOC());
    };
    add_string(known_strings.Name, name);
    add_string(known_strings.Value, value);
    add_string(known_strings.Path, path);
    add_string(known_strings.Domain, domain);
    add_string(known_strings.SameSite, sameSite);
    add_string(known_strings.Priority, priority);

    zend::array_set(return_value, known_strings.Encode, encode_);
    zend::array_set(return_value, known_strings.Expires, expires);
    zend::array_set(return_value, known_strings.Secure, static_cast<bool>(secure));
    zend::array_set(return_value, known_strings.HttpOnly, static_cast<bool>(httpOnly));
    zend::array_set(return_value, known_strings.Partitioned, static_cast<bool>(partitioned));
}

HttpCookie::~Cookie() {
    reset();
}

static PHP_METHOD(swoole_http_cookie, __construct) {
    zend_bool encode = true;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_BOOL(encode)
    ZEND_PARSE_PARAMETERS_END();

    if (php_swoole_http_get_cookie(ZEND_THIS)) {
        zend_throw_error(nullptr, "Constructor of %s can only be called once", SW_Z_OBJCE_NAME_VAL_P(ZEND_THIS));
        RETURN_FALSE;
    }

    php_swoole_http_response_set_cookie(ZEND_THIS, new HttpCookie(encode));
}

template <HttpCookie *(HttpCookie::*Setter)(zend_string *)>
static inline void http_cookie_with_string(INTERNAL_FUNCTION_PARAMETERS) {
    HttpCookie *cookie = php_swoole_http_get_cooke_safety(ZEND_THIS);
    if (UNEXPECTED(!cookie)) {
        zend_throw_error(nullptr, "Swoole\\Http\\Cookie is not initialized");
        RETURN_THROWS();
    }
    zend_string *value;
    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_STR(value)
    ZEND_PARSE_PARAMETERS_END();

    (cookie->*Setter)(value);
    RETURN_ZVAL(ZEND_THIS, 1, 0);
}

template <HttpCookie *(HttpCookie::*Setter)(zend_bool)>
static inline void http_cookie_with_bool(INTERNAL_FUNCTION_PARAMETERS) {
    HttpCookie *cookie = php_swoole_http_get_cooke_safety(ZEND_THIS);
    if (UNEXPECTED(!cookie)) {
        zend_throw_error(nullptr, "Swoole\\Http\\Cookie is not initialized");
        RETURN_THROWS();
    }
    zend_bool value = false;
    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_BOOL(value)
    ZEND_PARSE_PARAMETERS_END();

    (cookie->*Setter)(value);
    RETURN_ZVAL(ZEND_THIS, 1, 0);
}

static PHP_METHOD(swoole_http_cookie, withName) {
    http_cookie_with_string<&HttpCookie::withName>(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

static PHP_METHOD(swoole_http_cookie, withValue) {
    http_cookie_with_string<&HttpCookie::withValue>(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

static PHP_METHOD(swoole_http_cookie, withExpires) {
    zend_long expires = 0;
    HttpCookie *cookie = php_swoole_http_get_cooke_safety(ZEND_THIS);
    if (UNEXPECTED(!cookie)) {
        zend_throw_error(nullptr, "Swoole\\Http\\Cookie is not initialized");
        RETURN_THROWS();
    }

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(expires)
    ZEND_PARSE_PARAMETERS_END();

    cookie->withExpires(expires);
    RETURN_ZVAL(ZEND_THIS, 1, 0);
}

static PHP_METHOD(swoole_http_cookie, withPath) {
    http_cookie_with_string<&HttpCookie::withPath>(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

static PHP_METHOD(swoole_http_cookie, withDomain) {
    http_cookie_with_string<&HttpCookie::withDomain>(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

static PHP_METHOD(swoole_http_cookie, withSecure) {
    http_cookie_with_bool<&HttpCookie::withSecure>(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

static PHP_METHOD(swoole_http_cookie, withHttpOnly) {
    http_cookie_with_bool<&HttpCookie::withHttpOnly>(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

static PHP_METHOD(swoole_http_cookie, withSameSite) {
    http_cookie_with_string<&HttpCookie::withSameSite>(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

static PHP_METHOD(swoole_http_cookie, withPriority) {
    http_cookie_with_string<&HttpCookie::withPriority>(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

static PHP_METHOD(swoole_http_cookie, withPartitioned) {
    http_cookie_with_bool<&HttpCookie::withPartitioned>(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

static PHP_METHOD(swoole_http_cookie, toString) {
    ZEND_PARSE_PARAMETERS_NONE();

    auto cookie = php_swoole_http_get_cooke_safety(ZEND_THIS);
    if (UNEXPECTED(!cookie)) {
        RETURN_FALSE;
    }
    auto cookie_str = cookie->toString();
    if (!cookie_str) {
        RETURN_FALSE;
    }
    ZVAL_STR(return_value, cookie_str);
}

static PHP_METHOD(swoole_http_cookie, toArray) {
    ZEND_PARSE_PARAMETERS_NONE();

    auto cookie = php_swoole_http_get_cooke_safety(ZEND_THIS);
    if (UNEXPECTED(!cookie)) {
        zend_throw_error(nullptr, "Swoole\\Http\\Cookie is not initialized");
        RETURN_THROWS();
    }
    cookie->toArray(return_value);
}

static PHP_METHOD(swoole_http_cookie, reset) {
    ZEND_PARSE_PARAMETERS_NONE();

    auto cookie = php_swoole_http_get_cooke_safety(ZEND_THIS);
    if (UNEXPECTED(!cookie)) {
        return;
    }
    cookie->reset();
}
