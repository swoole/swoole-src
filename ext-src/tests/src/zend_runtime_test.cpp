#include "test_zend.h"

#include <atomic>
#include <string>
#include <thread>
#include <vector>

#include "main/php_output.h"

using namespace swoole::test;

// The embed runtime used by ext-tests does not run swoole's MINIT. Paths that
// raise Swoole warnings/exceptions (they read SWOOLE_G or swoole_exception_ce)
// therefore stay in the .phpt suite; everything below is pure C++/Zend logic.

// ---------------------------------------------------------------------------
// known strings
// ---------------------------------------------------------------------------
namespace {

struct KnownStringsGuard {
    zend::KnownStrings saved = zend::known_strings;

    KnownStringsGuard() {
        zend::known_strings = {};
    }

    ~KnownStringsGuard() {
        zend::known_strings = saved;
    }
};

void init_permanent_known_strings() {
    // Match the permanent interned-string storage used during MINIT.
    zend_interned_strings_switch_storage(false);
    zend::known_strings_init();
    zend_interned_strings_switch_storage(true);
}

}  // namespace

TEST(ZendRuntime, KnownStringsLifecycle) {
    KnownStringsGuard guard;
    EXPECT_EQ(zend::known_strings.Type, nullptr);
    EXPECT_EQ(zend::known_strings.ContentType, nullptr);
    EXPECT_EQ(zend::known_strings.Http2, nullptr);

    init_permanent_known_strings();
    zend_string *setting = zend::known_strings.Setting;
    ASSERT_NE(setting, nullptr);
    EXPECT_STREQ(ZSTR_VAL(setting), "setting");
    EXPECT_TRUE(ZSTR_IS_INTERNED(setting));
    EXPECT_STREQ(ZSTR_VAL(zend::known_strings.Http2), "HTTP/2");
    EXPECT_STREQ(ZSTR_VAL(zend::known_strings.ClassNameResolver), "Swoole\\NameResolver");

    zend::known_strings_dtor();
    EXPECT_EQ(zend::known_strings.Type, nullptr);
    EXPECT_EQ(zend::known_strings.ContentType, nullptr);
    EXPECT_EQ(zend::known_strings.Http2, nullptr);
    EXPECT_EQ(zend::known_strings.ClassNameResolver, nullptr);
}

TEST(ZendRuntime, KnownStringsPreserveCaseLengthsAndCachedHashes) {
    struct ExpectedString {
        zend_string *value;
        const char *literal;
    };
    const ExpectedString cases[] = {
        {zend::known_strings.ContentType, "content-type"},
        {zend::known_strings.ContentTypeCapitalized, "Content-Type"},
        {zend::known_strings.RequestMethod, "requestMethod"},
        {zend::known_strings.RequestMethod2, "request_method"},
        {zend::known_strings.SecWebSocketExtensionsCapitalized, "Sec-Websocket-Extensions"},
        {zend::known_strings.AddrLoopbackV4, "127.0.0.1"},
        {zend::known_strings.AddrLoopbackV6, "::1"},
        {zend::known_strings.ClassNameResolverCluster, "Swoole\\NameResolver\\Cluster"},
        {zend::known_strings.Http10, "HTTP/1.0"},
        {zend::known_strings.Http11, "HTTP/1.1"},
        {zend::known_strings.Http2, "HTTP/2"},
        {zend::known_strings.Value, "value"},
        {zend::known_strings.SameSite, "sameSite"},
        {zend::known_strings.Priority, "priority"},
        {zend::known_strings.Encode, "encode"},
        {zend::known_strings.Expires, "expires"},
        {zend::known_strings.Secure, "secure"},
        {zend::known_strings.HttpOnly, "httpOnly"},
        {zend::known_strings.Partitioned, "partitioned"},
        {zend::known_strings.SslVerifyResult, "ssl_verify_result"},
        {zend::known_strings.Status, "status"},
        {zend::known_strings.Close, "close"},
        {zend::known_strings.Set, "set"},
        {zend::known_strings.On, "on"},
        {zend::known_strings.GetCallback, "getcallback"},
        {zend::known_strings.Exists, "exists"},
        {zend::known_strings.GetClientInfo, "getclientinfo"},
        {zend::known_strings.Stop, "stop"},
        {zend::known_strings.Pop, "pop"},
        {zend::known_strings.Lookup, "lookup"},
        {zend::known_strings.Construct, "__construct"},
    };
    for (const auto &expected : cases) {
        ASSERT_NE(expected.value, nullptr) << expected.literal;
        EXPECT_STREQ(ZSTR_VAL(expected.value), expected.literal);
        EXPECT_EQ(ZSTR_LEN(expected.value), strlen(expected.literal));
        EXPECT_TRUE(ZSTR_IS_INTERNED(expected.value));
        EXPECT_TRUE(GC_FLAGS(expected.value) & IS_STR_PERSISTENT);
        EXPECT_NE(ZSTR_H(expected.value), 0u);
        EXPECT_EQ(ZSTR_H(expected.value), zend_hash_func(expected.literal, strlen(expected.literal)));
    }
    EXPECT_NE(zend::known_strings.ContentType, zend::known_strings.ContentTypeCapitalized);
}

TEST(ZendRuntime, KnownStringsReinitializeWithoutChangingInternedIdentity) {
    KnownStringsGuard guard;
    init_permanent_known_strings();
    zend_string *content_type = zend::known_strings.ContentType;
    ASSERT_NE(content_type, nullptr);
    zend::known_strings_dtor();
    EXPECT_EQ(zend::known_strings.ContentType, nullptr);
    init_permanent_known_strings();
    EXPECT_EQ(zend::known_strings.ContentType, content_type);
    zend::known_strings_dtor();
    // Clearing the aggregate must leave ownership with Zend's permanent interned-string pool.
    EXPECT_STREQ(ZSTR_VAL(content_type), "content-type");
}

// ---------------------------------------------------------------------------
// fetch_zend_string_by_val / assign_zend_string_by_val
// ---------------------------------------------------------------------------
TEST(ZendRuntime, FetchZendStringByVal) {
    zend_string *s = zend_string_init("abc", 3, false);
    EXPECT_EQ(zend::fetch_zend_string_by_val(ZSTR_VAL(s)), s);
    zend_string_release(s);
}

TEST(ZendRuntime, AssignZendStringByValAdoptsBuffer) {
    // The buffer was allocated with room for 8 bytes but only 4 are valid.
    zend_string *s = zend_string_alloc(8, false);
    memcpy(ZSTR_VAL(s), "wxyz!!!!", 8);
    ZvalGuard zv;
    zend::assign_zend_string_by_val(zv.ptr(), ZSTR_VAL(s), 4);

    ASSERT_EQ(Z_TYPE_P(zv.ptr()), IS_STRING);
    EXPECT_EQ(Z_STR_P(zv.ptr()), s);
    EXPECT_EQ(Z_STRLEN_P(zv.ptr()), 4u);
    EXPECT_STREQ(Z_STRVAL_P(zv.ptr()), "wxyz");
    // The zval adopts the single reference; it must not be bumped.
    EXPECT_ZSTR_REFCOUNT(s, 1);
}

// ---------------------------------------------------------------------------
// zend_string_append / zend_string_append_parts
// ---------------------------------------------------------------------------
TEST(ZendRuntime, AppendPartsRecordsPointerLengthPairs) {
    zend_string_append_part parts[3];
    zend_string_append_parts(
        parts, "ab", static_cast<size_t>(2), "cde", static_cast<size_t>(3), "", static_cast<size_t>(0));
    EXPECT_STREQ(parts[0].value, "ab");
    EXPECT_EQ(parts[0].length, 2u);
    EXPECT_STREQ(parts[1].value, "cde");
    EXPECT_EQ(parts[1].length, 3u);
    EXPECT_EQ(parts[2].length, 0u);
    EXPECT_EQ(parts[0].offset, 0u);
}

TEST(ZendRuntime, AppendMultiplePairsWithOneAllocation) {
    zend_string *s = zend_string_init("x", 1, false);
    s = zend_string_append(s, "ab", static_cast<size_t>(2), "", static_cast<size_t>(0), "cde", static_cast<size_t>(3));
    EXPECT_EQ(ZSTR_LEN(s), 6u);
    EXPECT_STREQ(ZSTR_VAL(s), "xabcde");
    zend_string_release(s);
}

TEST(ZendRuntime, AppendNothingKeepsTheSameString) {
    zend_string *s = zend_string_init("keep", 4, false);
    zend_string *before = s;
    s = zend_string_append(s, "", static_cast<size_t>(0));
    EXPECT_EQ(s, before);
    EXPECT_STREQ(ZSTR_VAL(s), "keep");
    zend_string_release(s);
}

TEST(ZendRuntime, AppendKeepsPersistentFlagAndSupportsSelfAppend) {
    zend_string *s = zend_string_init("ab", 2, true);
    // The source lives inside s itself and must survive the reallocation.
    s = zend_string_append(s, ZSTR_VAL(s), ZSTR_LEN(s), ZSTR_VAL(s) + 1, static_cast<size_t>(1));
    EXPECT_TRUE((GC_FLAGS(s) & IS_STR_PERSISTENT) != 0);
    EXPECT_STREQ(ZSTR_VAL(s), "ababb");
    zend_string_release(s);
}

// ---------------------------------------------------------------------------
// zend::String
// ---------------------------------------------------------------------------
TEST(ZendRuntime, StringDupAndEdup) {
    zend::String s("hello", 5);
    char *a = s.dup();
    char *b = s.edup();
    ASSERT_NE(a, nullptr);
    ASSERT_NE(b, nullptr);
    EXPECT_STREQ(a, "hello");
    EXPECT_STREQ(b, "hello");
    // Independent buffers, not views of the zend_string.
    EXPECT_NE(a, s.val());
    EXPECT_NE(b, s.val());
    sw_free(a);
    efree(b);

    zend::String empty("", 0);
    EXPECT_EQ(empty.dup(), nullptr);
    EXPECT_EQ(empty.edup(), nullptr);
}

TEST(ZendRuntime, StringCopySharesAndRtrimSeparates) {
    zend::String a("abc  \n", 6);
    zend::String b(a);
    EXPECT_EQ(a.get(), b.get());
    EXPECT_ZSTR_REFCOUNT(a.get(), 2);

    b.rtrim();
    EXPECT_EQ(b.to_std_string(), "abc");
    // The shared original is untouched.
    EXPECT_EQ(a.to_std_string(), std::string("abc  \n"));
    EXPECT_NE(a.get(), b.get());
}

// ---------------------------------------------------------------------------
// zend::setting
// ---------------------------------------------------------------------------
namespace {
// Simulates a pending PHP exception without needing an execution frame.
class PendingException {
  public:
    PendingException() {
        object_init_ex(&zv_, zend_ce_exception);
        EG(exception) = Z_OBJ(zv_);
    }

    ~PendingException() {
        if (EG(exception)) {
            zend_clear_exception();
        }
    }

  private:
    zval zv_;
};
}  // namespace

TEST(ZendRuntime, SettingParsersConvertValues) {
    zval v;
    ZVAL_STRING(&v, "42");
    EXPECT_EQ(zend::setting::get_long(&v), 42);
    EXPECT_DOUBLE_EQ(zend::setting::get_double(&v), 42.0);
    zval_ptr_dtor(&v);

    ZVAL_DOUBLE(&v, 1.5);
    EXPECT_DOUBLE_EQ(zend::setting::get_double(&v), 1.5);
    EXPECT_EQ(zend::setting::get_long(&v), 1);

    ZVAL_STRING(&v, "name");
    zend::String s = zend::setting::get_string(&v);
    EXPECT_EQ(s.to_std_string(), "name");
    zval_ptr_dtor(&v);
}

TEST(ZendRuntime, SettingGetSizeAcceptsQuantities) {
    zval v;
    ZVAL_LONG(&v, 123);
    EXPECT_EQ(zend::setting::get_size(&v), 123);

    ZVAL_STRING(&v, "2K");
    EXPECT_EQ(zend::setting::get_size(&v), 2048);
    zval_ptr_dtor(&v);

    ZVAL_STRING(&v, "3M");
    EXPECT_EQ(zend::setting::get_size(&v), 3 * 1024 * 1024);
    zval_ptr_dtor(&v);

    ZVAL_STRING(&v, "7");
    EXPECT_EQ(zend::setting::get_size(&v), 7);
    zval_ptr_dtor(&v);
}

TEST(ZendRuntime, SettingCheckedThrowsParseErrorOnPendingException) {
    EXPECT_EQ(zend::setting::checked(5), 5);

    PendingException pending;
    EXPECT_THROW(zend::setting::checked(5), zend::setting::ParseError);

    // The original PHP exception is left untouched for the caller.
    EXPECT_NE(EG(exception), nullptr);
}

// ---------------------------------------------------------------------------
// zend::Callable / sw_callable_*
// ---------------------------------------------------------------------------
TEST(ZendRuntime, CallableCallsAFunction) {
    ZvalGuard name;
    make_string(name.ptr(), "strlen");
    zend::Callable cb(name.ptr());
    ASSERT_TRUE(cb.ready());
    // The Callable keeps its own reference to the function value.
    EXPECT_EQ(cb.refcount(), zval_refcount(name.ptr()));

    ZvalGuard arg, retval;
    make_string(arg.ptr(), "abcd");
    EXPECT_TRUE(cb.call(1, arg.ptr(), retval.ptr()));
    EXPECT_EQ(Z_LVAL_P(retval.ptr()), 4);
    ASSERT_NE(cb.ptr(), nullptr);
    EXPECT_NE(cb.ptr()->function_handler, nullptr);
}

TEST(ZendRuntime, DeferredCallbackTakesOwnershipUntilExecutionEnds) {
    ZvalGuard name, arg, retval;
    make_string(name.ptr(), "strlen");
    make_string(arg.ptr(), "swoole");
    const uint32_t before = zval_refcount(name.ptr());

    {
        auto queued = zend::DeferredCallback::create(name.ptr());
        ASSERT_NE(queued, nullptr);
        auto running = zend::DeferredCallback::take(queued.release());
        EXPECT_EQ(zval_refcount(name.ptr()), before + 1);
        ASSERT_TRUE(running->call(1, arg.ptr(), retval.ptr()));
        ASSERT_EQ(Z_TYPE_P(retval.ptr()), IS_LONG);
        EXPECT_EQ(Z_LVAL_P(retval.ptr()), 6);
    }
    EXPECT_EQ(zval_refcount(name.ptr()), before);
    zend::DeferredCallback::shutdown();
}

TEST(ZendRuntime, DeferredCallbackShutdownReclaimsPendingCallbacks) {
    ZvalGuard name;
    make_string(name.ptr(), "strlen");
    const uint32_t before = zval_refcount(name.ptr());

    auto *pending = zend::DeferredCallback::create(name.ptr()).release();
    auto *discarded = zend::DeferredCallback::create(name.ptr()).release();
    EXPECT_EQ(zval_refcount(name.ptr()), before + 2);
    zend::DeferredCallback::release(discarded);
    EXPECT_EQ(zval_refcount(name.ptr()), before + 1);

    zend::DeferredCallback::shutdown();
    EXPECT_EQ(zval_refcount(name.ptr()), before);
    // A reactor can discard its queue after the request has already destroyed the pool.
    zend::DeferredCallback::release(pending);
    zend::DeferredCallback::shutdown();
    EXPECT_EQ(zval_refcount(name.ptr()), before);

    auto next = zend::DeferredCallback::create(name.ptr());
    ASSERT_NE(next, nullptr);
    EXPECT_EQ(zval_refcount(name.ptr()), before + 1);
    next.reset();
    EXPECT_EQ(zval_refcount(name.ptr()), before);
    zend::DeferredCallback::shutdown();
}

TEST(ZendRuntime, CallableDupAndCopyFunctionShareTheFunctionValue) {
    ZvalGuard name;
    make_string(name.ptr(), "strtoupper");
    zend::Callable cb(name.ptr());
    ASSERT_TRUE(cb.ready());
    const uint32_t base = cb.refcount();

    std::unique_ptr<zend::Callable> copy(cb.dup());
    ASSERT_TRUE(copy->ready());
    EXPECT_EQ(cb.refcount(), base + 1);
    EXPECT_EQ(copy->refcount(), base + 1);
    EXPECT_EQ(copy->refcount_ptr(), cb.refcount_ptr());

    ZvalGuard function;
    cb.copy_function(function.ptr());
    EXPECT_EQ(Z_TYPE_P(function.ptr()), IS_STRING);
    EXPECT_STREQ(Z_STRVAL_P(function.ptr()), "strtoupper");
    EXPECT_EQ(cb.refcount(), base + 2);

    function.release();
    copy.reset();
    EXPECT_EQ(cb.refcount(), base);

    // The duplicate is independently callable after the original is gone.
    ZvalGuard arg, retval;
    make_string(arg.ptr(), "aB");
    EXPECT_TRUE(cb.call(1, arg.ptr(), retval.ptr()));
    EXPECT_STREQ(Z_STRVAL_P(retval.ptr()), "AB");
}

TEST(ZendRuntime, CallableAddsFunctionToGcBuffer) {
    ZvalGuard name;
    make_string(name.ptr(), "strlen");
    zend::Callable cb(name.ptr());
    ASSERT_TRUE(cb.ready());

    zend_get_gc_buffer *buffer = zend_get_gc_buffer_create();
    cb.add_to_gc_buffer(buffer);
    EXPECT_GT(buffer->cur, buffer->start);
    zval *table;
    int n;
    zend_get_gc_buffer_use(buffer, &table, &n);
    EXPECT_EQ(n, 1);
}

TEST(ZendRuntime, SwCallableCreateFreeRoundTrip) {
    ZvalGuard name;
    make_string(name.ptr(), "strlen");
    const uint32_t before = zval_refcount(name.ptr());

    zend::Callable *cb = sw_callable_create(name.ptr());
    ASSERT_NE(cb, nullptr);
    EXPECT_TRUE(cb->ready());
    EXPECT_EQ(zval_refcount(name.ptr()), before + 1);

    sw_callable_free(cb);
    EXPECT_EQ(zval_refcount(name.ptr()), before);
}

TEST(ZendRuntime, SwCallableCreateForSettingAcceptsCallable) {
    ZvalGuard name;
    make_string(name.ptr(), "strlen");
    zend::Callable *cb = sw_callable_create_for_setting(name.ptr());
    ASSERT_NE(cb, nullptr);
    sw_callable_free(cb);
}

TEST(ZendRuntime, SwCallableCreateExNullHandling) {
    // A missing or null callback is allowed by default and yields no Callable and no exception.
    EXPECT_EQ(sw_callable_create_ex(nullptr, "cb"), nullptr);
    ZvalGuard null_value;
    ZVAL_NULL(null_value.ptr());
    EXPECT_EQ(sw_callable_create_ex(null_value.ptr(), "cb"), nullptr);
    EXPECT_EQ(EG(exception), nullptr);

    ZvalGuard name;
    make_string(name.ptr(), "strlen");
    zend::Callable *cb = sw_callable_create_ex(name.ptr(), "cb", false);
    ASSERT_NE(cb, nullptr);
    sw_callable_free(cb);
}

// ---------------------------------------------------------------------------
// zend::ConcurrencyHashMap
// ---------------------------------------------------------------------------
TEST(ZendRuntime, ConcurrencyHashMapBasics) {
    zend::ConcurrencyHashMap<int, int> map(-1);
    EXPECT_EQ(map.get(1), -1);
    EXPECT_FALSE(map.exists(1));

    map.set(1, 10);
    map.set(2, 20);
    EXPECT_TRUE(map.exists(1));
    EXPECT_EQ(map.get(1), 10);
    map.set(1, 11);
    EXPECT_EQ(map.get(1), 11);

    map.del(1);
    EXPECT_FALSE(map.exists(1));
    EXPECT_EQ(map.get(1), -1);
    map.del(99);  // deleting a missing key is a no-op

    map.clear();
    EXPECT_FALSE(map.exists(2));
}

TEST(ZendRuntime, ConcurrencyHashMapEachAllowsReentrantMutation) {
    zend::ConcurrencyHashMap<int, int> map(0);
    for (int i = 0; i < 5; i++) {
        map.set(i, i * 10);
    }

    int visited = 0;
    map.each([&](int key, int value) {
        visited++;
        EXPECT_EQ(value, key * 10);
        // The callback runs on a snapshot, so mutating the map here is safe.
        map.set(key + 100, 1);
        map.del(key);
    });
    EXPECT_EQ(visited, 5);
    EXPECT_FALSE(map.exists(0));
    EXPECT_TRUE(map.exists(100));
}

TEST(ZendRuntime, ConcurrencyHashMapSurvivesConcurrentWriters) {
    zend::ConcurrencyHashMap<int, int> map(0);
    constexpr int kThreads = 4;
    constexpr int kPerThread = 500;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; t++) {
        threads.emplace_back([&map, t] {
            for (int i = 0; i < kPerThread; i++) {
                map.set(t * kPerThread + i, i);
                map.get(i);
            }
        });
    }
    for (auto &th : threads) {
        th.join();
    }

    int count = 0;
    map.each([&](int, int) { count++; });
    EXPECT_EQ(count, kThreads * kPerThread);
}

// ---------------------------------------------------------------------------
// zend::Array / ArrayIterator / KeyValue
// ---------------------------------------------------------------------------
TEST(ZendRuntime, ArrayIteratorSkipsUndefBuckets) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), ZEND_STRL("a"), static_cast<zend_long>(1));
    zend::array_set(arr.ptr(), ZEND_STRL("b"), static_cast<zend_long>(2));
    zend::array_set(arr.ptr(), ZEND_STRL("c"), static_cast<zend_long>(3));
    zend_hash_str_del(Z_ARRVAL_P(arr.ptr()), ZEND_STRL("b"));

    zend::Array wrapper(arr.ptr());
    EXPECT_EQ(wrapper.count(), 2u);
    std::vector<std::string> keys;
    for (auto it = wrapper.begin(); it != wrapper.end(); it++) {
        keys.push_back(it.key());
    }
    EXPECT_EQ(keys, (std::vector<std::string>{"a", "c"}));
}

TEST(ZendRuntime, ArrayIteratorOnEmptyArray) {
    ArrGuard arr;
    zend::Array wrapper(arr.ptr());
    EXPECT_EQ(wrapper.count(), 0u);
    EXPECT_FALSE(wrapper.begin() != wrapper.end());
}

TEST(ZendRuntime, ArraySetAndAppend) {
    ArrGuard arr;
    zend::Array wrapper(arr.ptr());
    zval a, b;
    ZVAL_LONG(&a, 1);
    ZVAL_LONG(&b, 2);
    EXPECT_TRUE(wrapper.append(&a));
    EXPECT_TRUE(wrapper.set(10, &b));
    EXPECT_EQ(wrapper.count(), 2u);
    EXPECT_EQ(Z_LVAL_P(zend_hash_index_find(Z_ARRVAL_P(arr.ptr()), 0)), 1);
    EXPECT_EQ(Z_LVAL_P(zend_hash_index_find(Z_ARRVAL_P(arr.ptr()), 10)), 2);
}

TEST(ZendRuntime, KeyValueAddToHonoursStringAndIntegerKeys) {
    ArrGuard dest;
    zend_string *key = zend_string_init("k", 1, false);
    ZvalGuard value;
    make_string(value.ptr(), "v");

    {
        zend::KeyValue by_key(0, key, value.ptr());
        EXPECT_ZSTR_REFCOUNT(key, 2);
        EXPECT_ZVAL_REFCOUNT(value.ptr(), 2);
        by_key.add_to(dest.ptr());
    }
    zend::KeyValue by_index(7, nullptr, value.ptr());
    by_index.add_to(dest.ptr());

    EXPECT_ZSTR_REFCOUNT(key, 2);  // one held by the array
    EXPECT_STREQ(Z_STRVAL_P(zend_hash_str_find(Z_ARRVAL_P(dest.ptr()), ZEND_STRL("k"))), "v");
    EXPECT_STREQ(Z_STRVAL_P(zend_hash_index_find(Z_ARRVAL_P(dest.ptr()), 7)), "v");
    zend_string_release(key);
}

// ---------------------------------------------------------------------------
// constants / print_error
// ---------------------------------------------------------------------------
TEST(ZendRuntime, AddConstantRegistersLongAndString) {
    zend::add_constant("SW_EXT_TEST_LONG", static_cast<zend_long>(123));
    zend::add_constant("SW_EXT_TEST_STRING", "text");

    zval *l = zend_get_constant_str(ZEND_STRL("SW_EXT_TEST_LONG"));
    ASSERT_NE(l, nullptr);
    EXPECT_EQ(Z_LVAL_P(l), 123);
    zval *s = zend_get_constant_str(ZEND_STRL("SW_EXT_TEST_STRING"));
    ASSERT_NE(s, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(s), "text");

    zend_hash_str_del(EG(zend_constants), ZEND_STRL("SW_EXT_TEST_LONG"));
    zend_hash_str_del(EG(zend_constants), ZEND_STRL("SW_EXT_TEST_STRING"));
}

TEST(ZendRuntime, PrintErrorReportsWithoutTerminating) {
    zval ex;
    object_init_ex(&ex, zend_ce_exception);
    zend_update_property_string(zend_ce_exception, Z_OBJ(ex), ZEND_STRL("message"), "boom from test");

    php_output_start_default();
    // zend_exception_error() consumes the exception object reference.
    zend::print_error(Z_OBJ(ex), E_WARNING);
    zval output;
    php_output_get_contents(&output);
    php_output_discard();

    ASSERT_EQ(Z_TYPE(output), IS_STRING);
    EXPECT_NE(strstr(Z_STRVAL(output), "boom from test"), nullptr);
    zval_ptr_dtor(&output);
    EXPECT_EQ(EG(exception), nullptr);
}
