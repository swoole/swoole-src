#include "test_zend.h"

#include <climits>
#include <cstring>

#include "php_swoole_process.h"

using namespace swoole::test;

// Pure helpers from php_swoole_private.h / php_swoole_cxx.h. Error paths that go through
// php_swoole_fatal_error() or throw (they need swoole's MINIT) are covered by the phpt suite.

namespace {

zval eval_value(const char *code) {
    zval retval;
    ZVAL_UNDEF(&retval);
    EXPECT_EQ(zend_eval_string(code, &retval, "php_private_helpers_test"), SUCCESS);
    return retval;
}

zend_class_entry *define_helper_class() {
    static zend_class_entry *ce = [] {
        EXPECT_EQ(zend_eval_string("class PhHelper { public $a = 3; public ?string $b = null;"
                                   " function twice($x) { return $x * 2; } }",
                                   nullptr,
                                   "php_private_helpers_test"),
                  SUCCESS);
        zend_string *name = zend_string_init("PhHelper", 8, false);
        zend_class_entry *found = zend_lookup_class(name);
        zend_string_release(name);
        return found;
    }();
    return ce;
}

}  // namespace

TEST(PhpPrivateHelpers, SocketPublicErrorUsesExposedPlatformConstants) {
    const bool had_sockets = sw_has_ext_sockets;
    ON_SCOPE_EXIT {
        sw_has_ext_sockets = had_sockets;
    };

    sw_has_ext_sockets = false;
    for (int code : {0, EINVAL, EBADF, ENOTCONN, ETIMEDOUT, ECONNREFUSED, ECONNRESET, EAGAIN}) {
        EXPECT_EQ(sw_socket_public_error(code), code);
    }
    EXPECT_EQ(sw_socket_public_error(SW_ERROR_SSL_RESET), SW_ERROR_SSL_RESET);

    sw_has_ext_sockets = true;
#ifdef _WIN32
    EXPECT_EQ(sw_socket_public_error(EINVAL), WSAEINVAL);
    EXPECT_EQ(sw_socket_public_error(EBADF), WSAEBADF);
    EXPECT_EQ(sw_socket_public_error(ENOTCONN), WSAENOTCONN);
    EXPECT_EQ(sw_socket_public_error(ETIMEDOUT), WSAETIMEDOUT);
    EXPECT_EQ(sw_socket_public_error(ECONNREFUSED), WSAECONNREFUSED);
    EXPECT_EQ(sw_socket_public_error(ECONNRESET), WSAECONNRESET);
#else
    for (int code : {EINVAL, EBADF, ENOTCONN, ETIMEDOUT, ECONNREFUSED, ECONNRESET}) {
        EXPECT_EQ(sw_socket_public_error(code), code);
    }
#endif
    EXPECT_EQ(sw_socket_public_error(0), 0);
    EXPECT_EQ(sw_socket_public_error(SW_ERROR_SSL_RESET), SW_ERROR_SSL_RESET);
}

// ---------------------------------------------------------------------------
// function metadata and callable resolution
// ---------------------------------------------------------------------------
TEST(PhpPrivateHelpers, FunctionMaxNumArgs) {
    zend_function *fixed = zend::get_function("strlen", 6);
    ASSERT_NE(fixed, nullptr);
    EXPECT_EQ(sw_zend_function_max_num_args(fixed), 1);

    zend_function *variadic = zend::get_function("sprintf", 7);
    ASSERT_NE(variadic, nullptr);
    // The variadic argument is not counted in num_args, so the helper reports "unbounded".
    EXPECT_EQ(static_cast<uint32_t>(sw_zend_function_max_num_args(variadic)), UINT32_MAX);
}

TEST(PhpPrivateHelpers, IsCallableExFillsNameAndCache) {
    ZvalGuard fn;
    make_string(fn.ptr(), "strtoupper");
    zend_fcall_info_cache fcc;
    char *name = nullptr;
    size_t name_len = 0;
    char *error = nullptr;

    EXPECT_TRUE(sw_zend_is_callable_ex(fn.ptr(), nullptr, 0, &name, &name_len, &fcc, &error));
    ASSERT_NE(name, nullptr);
    EXPECT_STREQ(name, "strtoupper");
    EXPECT_EQ(name_len, 10u);
    EXPECT_NE(fcc.function_handler, nullptr);
    efree(name);  // the name is an emalloc copy owned by the caller
    if (error) {
        efree(error);
    }
}

TEST(PhpPrivateHelpers, IsCallableExReportsNotCallable) {
    ZvalGuard fn;
    make_string(fn.ptr(), "no_such_function_xyz");
    char *name = nullptr;
    char *error = nullptr;

    EXPECT_FALSE(sw_zend_is_callable_ex(fn.ptr(), nullptr, 0, &name, nullptr, nullptr, &error));
    // The name is still produced so callers can build their own error message.
    ASSERT_NE(name, nullptr);
    EXPECT_STREQ(name, "no_such_function_xyz");
    efree(name);
    if (error) {
        efree(error);
    }
}

TEST(PhpPrivateHelpers, CallFunctionExByNameAndByCache) {
    ZvalGuard fn;
    make_string(fn.ptr(), "strlen");
    ZvalGuard arg;
    make_string(arg.ptr(), "hello");

    ZvalGuard ret;
    EXPECT_EQ(sw_zend_call_function_ex(fn.ptr(), nullptr, 1, arg.ptr(), ret.ptr()), SUCCESS);
    EXPECT_EQ(Z_LVAL_P(ret.ptr()), 5);

    zend_fcall_info_cache fcc;
    ASSERT_TRUE(sw_zend_is_callable_ex(fn.ptr(), nullptr, 0, nullptr, nullptr, &fcc, nullptr));
    ZvalGuard ret2;
    EXPECT_EQ(sw_zend_call_function_ex(nullptr, &fcc, 1, arg.ptr(), ret2.ptr()), SUCCESS);
    EXPECT_EQ(Z_LVAL_P(ret2.ptr()), 5);

    // A NULL retval must not leak the temporary return value.
    EXPECT_EQ(sw_zend_call_function_ex(fn.ptr(), nullptr, 1, arg.ptr(), nullptr), SUCCESS);
    EXPECT_EQ(sw_zend_call_function_ex2(fn.ptr(), nullptr, 1, arg.ptr(), nullptr), SUCCESS);
    EXPECT_EQ(EG(exception), nullptr);
}

TEST(PhpPrivateHelpers, CallFunctionAnywayDiscardsUnusedReturnValue) {
    ZvalGuard fn;
    make_string(fn.ptr(), "strrev");
    ZvalGuard arg;
    make_string(arg.ptr(), "abc");

    zend_fcall_info fci = {};
    fci.size = sizeof(fci);
    ZVAL_COPY_VALUE(&fci.function_name, fn.ptr());
    fci.params = arg.ptr();
    fci.param_count = 1;
    fci.retval = nullptr;
    EXPECT_EQ(sw_zend_call_function_anyway(&fci, nullptr), SUCCESS);

    ZvalGuard ret;
    fci.retval = ret.ptr();
    EXPECT_EQ(sw_zend_call_function_anyway(&fci, nullptr), SUCCESS);
    EXPECT_STREQ(Z_STRVAL_P(ret.ptr()), "cba");
}

// ---------------------------------------------------------------------------
// fci persistence
// ---------------------------------------------------------------------------
TEST(PhpPrivateHelpers, FciParamsPersistCopiesAndDiscardReleases) {
    ZvalGuard p0, p1;
    make_string(p0.ptr(), "first-persisted-param");
    make_string(p1.ptr(), "second-persisted-param");
    zval params[2];
    ZVAL_COPY_VALUE(&params[0], p0.ptr());
    ZVAL_COPY_VALUE(&params[1], p1.ptr());

    zend_fcall_info fci = {};
    fci.params = params;
    fci.param_count = 2;
    sw_zend_fci_params_persist(&fci);

    // A fresh array owns its own references; the originals are untouched.
    EXPECT_NE(fci.params, params);
    EXPECT_ZVAL_REFCOUNT(p0.ptr(), 2);
    EXPECT_ZVAL_REFCOUNT(p1.ptr(), 2);
    EXPECT_STREQ(Z_STRVAL(fci.params[1]), "second-persisted-param");

    sw_zend_fci_params_discard(&fci);
    EXPECT_ZVAL_REFCOUNT(p0.ptr(), 1);
    EXPECT_ZVAL_REFCOUNT(p1.ptr(), 1);
}

TEST(PhpPrivateHelpers, FciParamsPersistWithoutParamsIsNoop) {
    zend_fcall_info fci = {};
    zval *before = fci.params;
    sw_zend_fci_params_persist(&fci);
    EXPECT_EQ(fci.params, before);
    sw_zend_fci_params_discard(&fci);
}

TEST(PhpPrivateHelpers, FciCachePersistKeepsClosureAndObjectAlive) {
    ZvalGuard closure;
    zval tmp = eval_value("function ($x) { return $x + 1; }");
    ZVAL_COPY_VALUE(closure.ptr(), &tmp);

    zend_fcall_info_cache fcc;
    ASSERT_TRUE(sw_zend_is_callable_ex(closure.ptr(), nullptr, 0, nullptr, nullptr, &fcc, nullptr));
    ASSERT_TRUE(fcc.function_handler->op_array.fn_flags & ZEND_ACC_CLOSURE);
    const uint32_t before = GC_REFCOUNT(Z_OBJ_P(closure.ptr()));

    sw_zend_fci_cache_persist(&fcc);
    EXPECT_EQ(GC_REFCOUNT(Z_OBJ_P(closure.ptr())), before + 1);
    sw_zend_fci_cache_discard(&fcc);
    EXPECT_EQ(GC_REFCOUNT(Z_OBJ_P(closure.ptr())), before);
}

TEST(PhpPrivateHelpers, FciCachePersistHoldsBoundObject) {
    zend_class_entry *ce = define_helper_class();
    ASSERT_NE(ce, nullptr);
    ZvalGuard obj;
    ASSERT_EQ(object_init_ex(obj.ptr(), ce), SUCCESS);

    ZvalGuard method;
    array_init(method.ptr());
    Z_ADDREF_P(obj.ptr());
    add_next_index_zval(method.ptr(), obj.ptr());
    add_next_index_string(method.ptr(), "twice");

    zend_fcall_info_cache fcc;
    ASSERT_TRUE(sw_zend_is_callable_ex(method.ptr(), nullptr, 0, nullptr, nullptr, &fcc, nullptr));
    ASSERT_EQ(fcc.object, Z_OBJ_P(obj.ptr()));
    const uint32_t before = GC_REFCOUNT(fcc.object);

    sw_zend_fci_cache_persist(&fcc);
    EXPECT_EQ(GC_REFCOUNT(fcc.object), before + 1);
    sw_zend_fci_cache_discard(&fcc);
    EXPECT_EQ(GC_REFCOUNT(Z_OBJ_P(obj.ptr())), before);
}

// ---------------------------------------------------------------------------
// object creation
// ---------------------------------------------------------------------------
TEST(PhpPrivateHelpers, CreateObjectInitializesDefaultsAndHandlers) {
    zend_class_entry *ce = define_helper_class();
    ASSERT_NE(ce, nullptr);

    zend_object_handlers handlers = std_object_handlers;
    zend_object *obj = sw_zend_create_object(ce, &handlers);
    ASSERT_NE(obj, nullptr);
    EXPECT_EQ(obj->ce, ce);
    EXPECT_EQ(obj->handlers, &handlers);
    EXPECT_EQ(GC_REFCOUNT(obj), 1u);

    zval zv;
    ZVAL_OBJ(&zv, obj);
    EXPECT_EQ(zend::object_get_long(&zv, ZEND_STRL("a")), 3);
    zval_ptr_dtor(&zv);
}

// ---------------------------------------------------------------------------
// URL encoding
// ---------------------------------------------------------------------------
TEST(PhpPrivateHelpers, UrlEncodeReturnsOwnedCopyAndLength) {
    size_t len = 0;
    char *encoded = php_swoole_url_encode("a b&c=d/é", 10, &len);
    ASSERT_NE(encoded, nullptr);
    EXPECT_STREQ(encoded, "a+b%26c%3Dd%2F%C3%A9");
    EXPECT_EQ(len, strlen(encoded));
    efree(encoded);

    encoded = php_swoole_url_encode("", 0, &len);
    ASSERT_NE(encoded, nullptr);
    EXPECT_EQ(len, 0u);
    EXPECT_STREQ(encoded, "");
    efree(encoded);
}

TEST(PhpPrivateHelpers, HttpBuildQueryEncodesArrays) {
    ZvalGuard data;
    array_init(data.ptr());
    add_assoc_long(data.ptr(), "a", 1);
    add_assoc_string(data.ptr(), "b", "x y");

    smart_str buf = {};
    size_t len = 0;
    char *query = php_swoole_http_build_query(data.ptr(), &len, &buf);
    ASSERT_NE(query, nullptr);
    EXPECT_EQ(std::string(query, len), "a=1&b=x+y");
    smart_str_free(&buf);
}

TEST(PhpPrivateHelpers, HttpBuildQueryRejectsScalarsAndEmpty) {
    ZvalGuard scalar;
    ZVAL_LONG(scalar.ptr(), 5);
    smart_str buf = {};
    size_t len = 0;
    EXPECT_EQ(php_swoole_http_build_query(scalar.ptr(), &len, &buf), nullptr);

    ZvalGuard empty;
    array_init(empty.ptr());
    EXPECT_EQ(php_swoole_http_build_query(empty.ptr(), &len, &buf), nullptr);
    smart_str_free(&buf);
}

// ---------------------------------------------------------------------------
// sizes, errors, message queue keys, cpu sets
// ---------------------------------------------------------------------------
TEST(PhpPrivateHelpers, ParseToSizeUnits) {
    zval v;
    ZVAL_STRING(&v, "1G");
    EXPECT_EQ(php_swoole_parse_to_size(&v), 1024L * 1024 * 1024);
    zval_ptr_dtor(&v);

    ZVAL_STRING(&v, "0");
    EXPECT_EQ(php_swoole_parse_to_size(&v), 0);
    zval_ptr_dtor(&v);

    ZVAL_DOUBLE(&v, 12.9);
    EXPECT_EQ(php_swoole_parse_to_size(&v), 12);
    ZVAL_TRUE(&v);
    EXPECT_EQ(php_swoole_parse_to_size(&v), 1);
}

TEST(PhpPrivateHelpers, IsFatalErrorReflectsLastError) {
    zend_string *saved_message = PG(last_error_message);
    int saved_type = PG(last_error_type);

    PG(last_error_message) = nullptr;
    EXPECT_FALSE(php_swoole_is_fatal_error());

    zend_string *msg = zend_string_init("boom", 4, true);
    PG(last_error_message) = msg;
    PG(last_error_type) = E_WARNING;
    EXPECT_FALSE(php_swoole_is_fatal_error());
    PG(last_error_type) = E_ERROR;
    EXPECT_TRUE(php_swoole_is_fatal_error());
    PG(last_error_type) = E_CORE_ERROR;
    EXPECT_TRUE(php_swoole_is_fatal_error());

    EXPECT_STREQ(php_swoole_get_last_error_message(), "boom");

    PG(last_error_message) = saved_message;
    PG(last_error_type) = saved_type;
    zend_string_release(msg);
}

TEST(PhpPrivateHelpers, LastErrorFileFallsBackToDash) {
    zend_string *saved = PG(last_error_file);
    PG(last_error_file) = nullptr;
    EXPECT_STREQ(php_swoole_get_last_error_file(), "-");

    zend_string *file = zend_string_init("/tmp/x.php", 10, true);
    PG(last_error_file) = file;
    EXPECT_STREQ(php_swoole_get_last_error_file(), "/tmp/x.php");

    PG(last_error_file) = saved;
    zend_string_release(file);
}

TEST(PhpPrivateHelpers, MsgqueueKeyRange) {
    EXPECT_TRUE(php_swoole_msgqueue_key_is_valid(0));
    EXPECT_TRUE(php_swoole_msgqueue_key_is_valid(1));
    EXPECT_TRUE(php_swoole_msgqueue_key_is_valid(INT_MAX));
    EXPECT_TRUE(php_swoole_msgqueue_key_is_valid(-1));
    EXPECT_TRUE(php_swoole_msgqueue_key_is_valid(INT_MIN));
    // Bit patterns above INT_MAX are still valid unsigned keys.
    EXPECT_TRUE(php_swoole_msgqueue_key_is_valid(static_cast<zend_long>(UINT_MAX)));

    EXPECT_FALSE(php_swoole_msgqueue_key_is_valid(static_cast<zend_long>(UINT_MAX) + 1));
    EXPECT_FALSE(php_swoole_msgqueue_key_is_valid(static_cast<zend_long>(INT_MIN) - 1));
}

#ifdef HAVE_CPU_AFFINITY
TEST(PhpPrivateHelpers, CpuSetRoundTrip) {
    cpu_set_t system_cpus;
    swoole_get_system_cpu_set(&system_cpus);
    int first = -1;
    for (int i = 0; i < swoole_get_cpu_id_limit(); i++) {
        if (CPU_ISSET(i, &system_cpus)) {
            first = i;
            break;
        }
    }
    ASSERT_GE(first, 0);

    ZvalGuard ids;
    array_init(ids.ptr());
    add_next_index_long(ids.ptr(), first);
    add_next_index_long(ids.ptr(), first);  // duplicates collapse into one bit

    cpu_set_t set;
    ASSERT_TRUE(php_swoole_array_to_cpu_set(ids.ptr(), &set));
    EXPECT_EQ(CPU_COUNT(&set), 1);
    EXPECT_TRUE(CPU_ISSET(first, &set));

    ZvalGuard back;
    php_swoole_cpu_set_to_array(back.ptr(), &set);
    ASSERT_EQ(Z_TYPE_P(back.ptr()), IS_ARRAY);
    ASSERT_EQ(zend_hash_num_elements(Z_ARRVAL_P(back.ptr())), 1u);
    EXPECT_EQ(Z_LVAL_P(zend_hash_index_find(Z_ARRVAL_P(back.ptr()), 0)), first);
}

TEST(PhpPrivateHelpers, CpuSetRejectsEmptyArray) {
    ZvalGuard ids;
    array_init(ids.ptr());
    cpu_set_t set;
    EXPECT_FALSE(php_swoole_array_to_cpu_set(ids.ptr(), &set));
}

TEST(PhpPrivateHelpers, CpuSetEmptyToEmptyArray) {
    cpu_set_t set;
    CPU_ZERO(&set);
    ZvalGuard out;
    php_swoole_cpu_set_to_array(out.ptr(), &set);
    ASSERT_EQ(Z_TYPE_P(out.ptr()), IS_ARRAY);
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(out.ptr())), 0u);
}
#endif
