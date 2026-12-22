#include "test_zend.h"

using namespace swoole::test;

namespace {

zend_class_entry *method_class() {
    static zend_class_entry *ce = [] {
        const char *code = "class ZmBase {"
                           " public $value;"
                           " public function __construct($value) { $this->value = $value; }"
                           " public function getCallback() { return 42; }"
                           " public function set($value) { return $value; }"
                           " public function on($first, $second) { return [$first, $second]; }"
                           " public function pop(&$value) { $value = 'changed'; }"
                           " public function close() { return 'base'; }"
                           " public function stop() { return static::class; }"
                           "}"
                           "class ZmChild extends ZmBase {"
                           " public function close() { return 'child'; }"
                           "}";
        EXPECT_EQ(zend_eval_string(code, nullptr, "zend_method_test"), SUCCESS);
        ZstrGuard name("ZmBase");
        zend_class_entry *entry = zend_lookup_class(name.get());
        EXPECT_NE(entry, nullptr);
        return entry;
    }();
    return ce;
}

}  // namespace

TEST(ZendMethod, ZeroArguments) {
    ZvalGuard obj;
    ASSERT_EQ(object_init_ex(obj.ptr(), method_class()), SUCCESS);
    zend::Variable result;

    EXPECT_EQ(zend::object_call(obj.ptr(), zend::known_strings.GetCallback, result.ptr()), result.ptr());
    ASSERT_EQ(Z_TYPE_P(result.ptr()), IS_LONG);
    EXPECT_EQ(Z_LVAL_P(result.ptr()), 42);
}

TEST(ZendMethod, OneArgumentBorrowsAndReturnsOwnedValue) {
    ZvalGuard obj;
    ASSERT_EQ(object_init_ex(obj.ptr(), method_class()), SUCCESS);
    ZvalGuard value;
    make_string(value.ptr(), "method argument");
    ZvalGuard result;

    zend::object_call(Z_OBJ_P(obj.ptr()), zend::known_strings.Set, result.ptr(), value.ptr());
    ASSERT_EQ(Z_TYPE_P(result.ptr()), IS_STRING);
    EXPECT_EQ(Z_STR_P(result.ptr()), Z_STR_P(value.ptr()));
    EXPECT_ZVAL_REFCOUNT(value.ptr(), 2);
    value.release();
    EXPECT_STREQ(Z_STRVAL_P(result.ptr()), "method argument");
    EXPECT_ZVAL_REFCOUNT(result.ptr(), 1);
}

TEST(ZendMethod, TwoArgumentsPreserveOrderAndReferences) {
    ZvalGuard obj;
    ASSERT_EQ(object_init_ex(obj.ptr(), method_class()), SUCCESS);
    ZvalGuard first;
    ZvalGuard second;
    make_string(first.ptr(), "first");
    make_string(second.ptr(), "second");
    ZvalGuard result;

    zend::object_call(obj.ptr(), zend::known_strings.On, result.ptr(), first.ptr(), second.ptr());
    ASSERT_EQ(Z_TYPE_P(result.ptr()), IS_ARRAY);
    zval *a = zend::array_get(result.ptr(), zend_ulong{0});
    zval *b = zend::array_get(result.ptr(), zend_ulong{1});
    ASSERT_NE(a, nullptr);
    ASSERT_NE(b, nullptr);
    EXPECT_EQ(Z_STR_P(a), Z_STR_P(first.ptr()));
    EXPECT_EQ(Z_STR_P(b), Z_STR_P(second.ptr()));
    EXPECT_ZVAL_REFCOUNT(first.ptr(), 2);
    EXPECT_ZVAL_REFCOUNT(second.ptr(), 2);
    result.release();
    EXPECT_ZVAL_REFCOUNT(first.ptr(), 1);
    EXPECT_ZVAL_REFCOUNT(second.ptr(), 1);
}

TEST(ZendMethod, DiscardedReturnValueIsReleased) {
    ZvalGuard obj;
    ASSERT_EQ(object_init_ex(obj.ptr(), method_class()), SUCCESS);
    ZvalGuard value;
    make_string(value.ptr(), "discarded result");

    for (int i = 0; i < 100; i++) {
        EXPECT_EQ(zend::object_call(obj.ptr(), zend::known_strings.Set, nullptr, value.ptr()), nullptr);
        EXPECT_EQ(zend::object_call(Z_OBJ_P(obj.ptr()), zend::known_strings.On, nullptr, value.ptr(), value.ptr()),
                  nullptr);
        EXPECT_ZVAL_REFCOUNT(value.ptr(), 1);
    }
}

TEST(ZendMethod, RuntimeClassSelectsOverrideAndCalledScope) {
    method_class();
    ZstrGuard name("ZmChild");
    zend_class_entry *ce = zend_lookup_class(name.get());
    ASSERT_NE(ce, nullptr);
    ZvalGuard obj;
    ASSERT_EQ(object_init_ex(obj.ptr(), ce), SUCCESS);
    ZvalGuard result;

    zend::object_call(obj.ptr(), zend::known_strings.Close, result.ptr());
    ASSERT_EQ(Z_TYPE_P(result.ptr()), IS_STRING);
    EXPECT_STREQ(Z_STRVAL_P(result.ptr()), "child");
    result.release();
    zend::object_call(Z_OBJ_P(obj.ptr()), zend::known_strings.Stop, result.ptr());
    ASSERT_EQ(Z_TYPE_P(result.ptr()), IS_STRING);
    EXPECT_STREQ(Z_STRVAL_P(result.ptr()), "ZmChild");
}

TEST(ZendMethod, EmptyCacheIsPopulatedAndReusable) {
    ZvalGuard obj;
    ASSERT_EQ(object_init_ex(obj.ptr(), method_class()), SUCCESS);
    zend_function *cache = nullptr;
    ZvalGuard result;

    zend::object_call(obj.ptr(), &cache, zend::known_strings.GetCallback, result.ptr());
    ASSERT_NE(cache, nullptr);
    EXPECT_EQ(cache,
              static_cast<zend_function *>(
                  zend_hash_find_ptr(&method_class()->function_table, zend::known_strings.GetCallback)));
    ASSERT_EQ(Z_TYPE_P(result.ptr()), IS_LONG);
    EXPECT_EQ(Z_LVAL_P(result.ptr()), 42);
    result.release();

    zend::object_call(Z_OBJ_P(obj.ptr()), &cache, zend::known_strings.GetCallback, result.ptr());
    ASSERT_EQ(Z_TYPE_P(result.ptr()), IS_LONG);
    EXPECT_EQ(Z_LVAL_P(result.ptr()), 42);
}

TEST(ZendMethod, CachedConstructorBorrowsArgument) {
    ZvalGuard obj;
    ASSERT_EQ(object_init_ex(obj.ptr(), method_class()), SUCCESS);
    ZvalGuard value;
    make_string(value.ptr(), "constructor argument");

    zend::object_call(
        obj.ptr(), &Z_OBJCE_P(obj.ptr())->constructor, zend::known_strings.Construct, nullptr, value.ptr());
    EXPECT_EQ(Z_STR_P(zend::object_get(obj.ptr(), ZEND_STRL("value"))), Z_STR_P(value.ptr()));
    EXPECT_ZVAL_REFCOUNT(value.ptr(), 2);
    obj.release();
    EXPECT_ZVAL_REFCOUNT(value.ptr(), 1);
}

TEST(ZendMethod, ReferenceArgumentCanBeModified) {
    ZvalGuard obj;
    ASSERT_EQ(object_init_ex(obj.ptr(), method_class()), SUCCESS);
    ZvalGuard value;
    make_string(value.ptr(), "before");
    ZVAL_MAKE_REF(value.ptr());

    zend::object_call(obj.ptr(), zend::known_strings.Pop, nullptr, value.ptr());
    ASSERT_EQ(Z_TYPE_P(value.ptr()), IS_REFERENCE);
    ASSERT_EQ(Z_TYPE_P(Z_REFVAL_P(value.ptr())), IS_STRING);
    EXPECT_STREQ(Z_STRVAL_P(Z_REFVAL_P(value.ptr())), "changed");
}

