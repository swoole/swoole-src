#include "test_zend.h"

#include <stdexcept>
#include <string>

using namespace swoole::test;

// ---------------------------------------------------------------------------
// object_get_long / object_get
// ---------------------------------------------------------------------------
TEST(ZendApi, ObjectGetLong) {
    ZvalGuard obj;
    make_object(obj.ptr());
    zend::object_set(obj.ptr(), ZEND_STRL("n"), static_cast<zend_long>(42));
    zend::object_set(obj.ptr(), ZEND_STRL("s"), "7");

    EXPECT_EQ(zend::object_get_long(obj.ptr(), ZEND_STRL("n")), 42);
    EXPECT_EQ(zend::object_get_long(obj.ptr(), ZEND_STRL("s")), 7);
    EXPECT_EQ(zend::object_get_long(obj.ptr(), ZEND_STRL("missing")), 0);
}

TEST(ZendApi, ObjectGetLongByZendObject) {
    ZvalGuard obj;
    make_object(obj.ptr());
    zend::object_set(obj.ptr(), ZEND_STRL("n"), static_cast<zend_long>(9));
    EXPECT_EQ(zend::object_get_long(Z_OBJ_P(obj.ptr()), ZEND_STRL("n")), 9);
}

TEST(ZendApi, ObjectGet) {
    ZvalGuard obj;
    make_object(obj.ptr());
    zend::object_set(obj.ptr(), ZEND_STRL("k"), "value");
    zval *property = zend::object_get(obj.ptr(), ZEND_STRL("k"));
    ASSERT_NE(property, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(property), "value");
}

// ---------------------------------------------------------------------------
// array_is_list / array_get / array_unset
// ---------------------------------------------------------------------------
TEST(ZendApi, ArrayHelpersAreList) {
    ArrGuard list;
    zval nul;
    ZVAL_NULL(&nul);
    zend::array_add(list.ptr(), &nul);
    EXPECT_TRUE(zend::array_is_list(list.ptr()));

    ArrGuard assoc;
    zend::array_set(assoc.ptr(), ZEND_STRL("k"), static_cast<zend_long>(1));
    EXPECT_FALSE(zend::array_is_list(assoc.ptr()));

    zval scalar;
    ZVAL_LONG(&scalar, 1);
    EXPECT_FALSE(zend::array_is_list(&scalar));
    EXPECT_FALSE(zend::array_is_list(nullptr));
}

TEST(ZendApi, ArrayGetAndUnset) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), ZEND_STRL("a"), static_cast<zend_long>(1));
    zend::array_set(arr.ptr(), ZEND_STRL("b"), static_cast<zend_long>(2));

    EXPECT_NE(zend::array_get(arr.ptr(), ZEND_STRL("a")), nullptr);
    EXPECT_EQ(zend::array_get(arr.ptr(), ZEND_STRL("missing")), nullptr);

    zend::array_unset(arr.ptr(), ZEND_STRL("a"));
    EXPECT_EQ(zend::array_get(arr.ptr(), ZEND_STRL("a")), nullptr);
    EXPECT_EQ(zend::array_count_safe(arr.ptr()), 1);
}

// ---------------------------------------------------------------------------
// zend::unserialize / json_decode
// ---------------------------------------------------------------------------
TEST(ZendApi, UnserializeArray) {
    zval result;
    ZVAL_UNDEF(&result);
    zend::unserialize(&result, ZEND_STRL("a:1:{s:1:\"k\";i:7;}"), nullptr);
    EXPECT_TRUE(ZVAL_IS_ARRAY(&result));
    zval *v = zend::array_get(&result, ZEND_STRL("k"));
    ASSERT_NE(v, nullptr);
    EXPECT_EQ(Z_LVAL_P(v), 7);
    zval_ptr_dtor(&result);
}

TEST(ZendApi, UnserializeInvalidReturnsFalse) {
    zval result;
    ZVAL_UNDEF(&result);
    zend::unserialize(&result, ZEND_STRL("not-a-serialized-value"), nullptr);
    EXPECT_FALSE(ZVAL_IS_ARRAY(&result));
    zval_ptr_dtor(&result);
}

TEST(ZendApi, JsonDecodeObject) {
    zval result;
    ZVAL_UNDEF(&result);
    zend::json_decode(&result, ZEND_STRL("{\"k\":7}"), 0, 512);
    EXPECT_TRUE(ZVAL_IS_OBJECT(&result) || ZVAL_IS_ARRAY(&result));
    zval_ptr_dtor(&result);
}

TEST(ZendApi, JsonDecodeEmptyInputIsNull) {
    zval result;
    ZVAL_UNDEF(&result);
    zend::json_decode(&result, "", 0, 0, 512);
    EXPECT_EQ(Z_TYPE_P(&result), IS_NULL);
}

// ---------------------------------------------------------------------------
// get_function (4 overloads)
// ---------------------------------------------------------------------------
TEST(ZendApi, GetFunction) {
    EXPECT_NE(zend::get_function(ZEND_STRL("strlen")), nullptr);
    EXPECT_EQ(zend::get_function(ZEND_STRL("swoole_no_such_function_xyz")), nullptr);

    std::string name("strlen");
    EXPECT_NE(zend::get_function(name), nullptr);

    zend_string *zname = zend_string_init("strlen", 6, false);
    EXPECT_NE(zend::get_function(zname), nullptr);
    zend_string_release(zname);
}

TEST(ZendApi, HookInternalMethod) {
    auto *original = zend::get_function(ZEND_STRL("strlen"));
    auto *replacement = zend::get_function(ZEND_STRL("strcmp"));
    ASSERT_NE(original, nullptr);
    ASSERT_NE(replacement, nullptr);
    const auto handler = replacement->internal_function.handler;
    ASSERT_NE(original->internal_function.handler, handler);

    // Use a local method table so the test never patches a registered PHP function.
    zend_class_entry ce = {};
    zend_function method = {};
    method.internal_function = original->internal_function;
    zend_hash_init(&ce.function_table, 1, nullptr, nullptr, 0);
    zend_hash_str_add_ptr(&ce.function_table, ZEND_STRL("example"), &method);

    zend::hook_internal_method(&ce, ZEND_STRL("example"), handler);
    EXPECT_EQ(method.internal_function.handler, handler);
    EXPECT_EQ(method.common.arg_info, original->common.arg_info);
    EXPECT_EQ(method.common.num_args, original->common.num_args);

    method.internal_function.type = ZEND_USER_FUNCTION;
    zend::hook_internal_method(&ce, ZEND_STRL("example"), original->internal_function.handler);
    EXPECT_EQ(method.internal_function.handler, handler);

    zend::hook_internal_method(&ce, ZEND_STRL("missing"), handler);
    EXPECT_EQ(zend_hash_num_elements(&ce.function_table), 1u);
    zend_hash_destroy(&ce.function_table);
}

// ---------------------------------------------------------------------------
// ConcurrencyHashMap (pure C++, no Zend state)
// ---------------------------------------------------------------------------
TEST(ZendApi, ConcurrencyHashMapBasics) {
    zend::ConcurrencyHashMap<int, int> map(-1);
    EXPECT_EQ(map.get(1), -1);
    EXPECT_FALSE(map.exists(1));

    map.set(1, 10);
    EXPECT_TRUE(map.exists(1));
    EXPECT_EQ(map.get(1), 10);

    map.del(1);
    EXPECT_FALSE(map.exists(1));
    EXPECT_EQ(map.get(1), -1);
}

TEST(ZendApi, ConcurrencyHashMapEachAndClear) {
    zend::ConcurrencyHashMap<int, int> map(0);
    map.set(1, 10);
    map.set(2, 20);
    map.set(3, 30);

    int sum = 0;
    map.each([&](int, int value) { sum += value; });
    EXPECT_EQ(sum, 60);

    map.clear();
    EXPECT_FALSE(map.exists(1));
    EXPECT_EQ(map.get(2), 0);
}

// each() used to set locked_ so nested calls skipped locking, but exists()
// always took std::unique_lock -> deadlock inside a callback. recursive_mutex
// makes all nested operations safe.
TEST(ZendApi, ConcurrencyHashMapReentrantCallback) {
    zend::ConcurrencyHashMap<int, int> map(-1);
    map.set(1, 10);

    map.each([&](int key, int value) {
        EXPECT_TRUE(map.exists(key));
        EXPECT_EQ(map.get(key), value);
        map.set(2, 20);
        map.del(1);
        map.clear();
        map.set(3, 30);
    });

    EXPECT_FALSE(map.exists(1));
    EXPECT_EQ(map.get(3), 30);
}

// A throwing callback must not leave any lock state behind.
TEST(ZendApi, ConcurrencyHashMapCallbackThrowKeepsLockConsistent) {
    zend::ConcurrencyHashMap<int, int> map(0);
    map.set(1, 10);

    try {
        map.each([](int, int) { throw std::runtime_error("boom"); });
        FAIL() << "expected the callback to throw";
    } catch (const std::runtime_error &) {
    }

    // If the lock were left held, these would hang or corrupt state.
    map.set(2, 20);
    EXPECT_EQ(map.get(2), 20);
    EXPECT_TRUE(map.exists(1));
    map.clear();
    EXPECT_FALSE(map.exists(2));
}

// object_get() must return a persistent pointer, or EG(uninitialized_zval) when
// the property is missing -- never a dangling static rv.
TEST(ZendApi, ObjectGetMissingIsNotNull) {
    ZvalGuard obj;
    make_object(obj.ptr());
    zval *property = zend::object_get(obj.ptr(), ZEND_STRL("missing"));
    ASSERT_NE(property, nullptr);
    EXPECT_TRUE(Z_TYPE_P(property) == IS_UNDEF || Z_TYPE_P(property) == IS_NULL);
}

TEST(ZendApi, ObjectGetReturnsPersistentPointer) {
    ZvalGuard obj;
    make_object(obj.ptr());
    zend::object_set(obj.ptr(), ZEND_STRL("k"), "v");

    zval *first = zend::object_get(obj.ptr(), ZEND_STRL("k"));
    ASSERT_NE(first, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(first), "v");

    zval *second = zend::object_get(obj.ptr(), ZEND_STRL("k"));
    EXPECT_EQ(second, first);
    EXPECT_STREQ(Z_STRVAL_P(second), "v");
}
