#include "test_zend.h"

#include <cstring>

using namespace swoole::test;

// ---------------------------------------------------------------------------
// ZVAL_IS_* predicates
// ---------------------------------------------------------------------------
TEST(PhpPrivate, ZvalTypePredicates) {
    zval v;

    ZVAL_UNDEF(&v);
    EXPECT_TRUE(ZVAL_IS_UNDEF(&v));
    EXPECT_FALSE(ZVAL_IS_TRUE(&v));

    ZVAL_TRUE(&v);
    EXPECT_TRUE(ZVAL_IS_TRUE(&v));
    EXPECT_TRUE(ZVAL_IS_BOOL(&v));
    EXPECT_TRUE(Z_BVAL_P(&v));
    EXPECT_FALSE(ZVAL_IS_FALSE(&v));

    ZVAL_FALSE(&v);
    EXPECT_TRUE(ZVAL_IS_FALSE(&v));
    EXPECT_TRUE(ZVAL_IS_BOOL(&v));
    EXPECT_FALSE(Z_BVAL_P(&v));

    ZVAL_LONG(&v, 7);
    EXPECT_TRUE(ZVAL_IS_LONG(&v));
    EXPECT_FALSE(ZVAL_IS_STRING(&v));

    ZVAL_STRING(&v, "");
    EXPECT_TRUE(ZVAL_IS_STRING(&v));
    EXPECT_TRUE(ZVAL_IS_EMPTY_STRING(&v));
    zval_ptr_dtor(&v);

    ZVAL_STRING(&v, "x");
    EXPECT_TRUE(ZVAL_IS_STRING(&v));
    EXPECT_FALSE(ZVAL_IS_EMPTY_STRING(&v));
    zval_ptr_dtor(&v);

    ZVAL_NULL(&v);
    EXPECT_FALSE(ZVAL_IS_UNDEF(&v));
    EXPECT_FALSE(ZVAL_IS_ARRAY(&v));
    EXPECT_FALSE(ZVAL_IS_OBJECT(&v));
    EXPECT_FALSE(ZVAL_IS_REF(&v));
}

TEST(PhpPrivate, ZvalPredicatesOnArrayAndObject) {
    ArrGuard arr;
    EXPECT_TRUE(ZVAL_IS_ARRAY(arr.ptr()));

    ZvalGuard obj;
    make_object(obj.ptr());
    EXPECT_TRUE(ZVAL_IS_OBJECT(obj.ptr()));
    EXPECT_FALSE(ZVAL_IS_ARRAY(obj.ptr()));
}

// ---------------------------------------------------------------------------
// php_swoole_array_length_safe
// ---------------------------------------------------------------------------
TEST(PhpPrivate, ArrayLengthSafe) {
    zval scalar;
    ZVAL_LONG(&scalar, 1);
    EXPECT_EQ(php_swoole_array_length_safe(&scalar), 0);
    EXPECT_EQ(php_swoole_array_length_safe(nullptr), 0);

    zval undef;
    ZVAL_UNDEF(&undef);
    EXPECT_EQ(php_swoole_array_length_safe(&undef), 0);

    ArrGuard arr;
    EXPECT_EQ(php_swoole_array_length_safe(arr.ptr()), 0);
    zend::array_set(arr.ptr(), ZEND_STRL("a"), static_cast<zend_long>(1));
    zend::array_set(arr.ptr(), ZEND_STRL("b"), static_cast<zend_long>(2));
    EXPECT_EQ(php_swoole_array_length_safe(arr.ptr()), 2);
}

// ---------------------------------------------------------------------------
// add_assoc_ulong_safe_ex: values above ZEND_LONG_MAX become strings
// ---------------------------------------------------------------------------
TEST(PhpPrivate, AddAssocUlongSafe) {
    ArrGuard arr;
    add_assoc_ulong_safe_ex(arr.ptr(), ZEND_STRL("small"), 42);
    add_assoc_ulong_safe(arr.ptr(), "max", static_cast<zend_ulong>(ZEND_LONG_MAX));
    add_assoc_ulong_safe_ex(arr.ptr(), ZEND_STRL("overflow"), static_cast<zend_ulong>(ZEND_LONG_MAX) + 1);
    add_assoc_ulong_safe_ex(arr.ptr(), ZEND_STRL("umax"), ~static_cast<zend_ulong>(0));

    zval *small = zend::array_get(arr.ptr(), ZEND_STRL("small"));
    zval *max = zend::array_get(arr.ptr(), ZEND_STRL("max"));
    zval *overflow = zend::array_get(arr.ptr(), ZEND_STRL("overflow"));
    zval *umax = zend::array_get(arr.ptr(), ZEND_STRL("umax"));
    ASSERT_NE(small, nullptr);
    ASSERT_NE(max, nullptr);
    ASSERT_NE(overflow, nullptr);
    ASSERT_NE(umax, nullptr);

    EXPECT_EQ(Z_TYPE_P(small), IS_LONG);
    EXPECT_EQ(Z_LVAL_P(small), 42);
    EXPECT_EQ(Z_TYPE_P(max), IS_LONG);
    EXPECT_EQ(Z_LVAL_P(max), ZEND_LONG_MAX);

    // Ultra-large values must not be truncated into a negative zend_long.
    EXPECT_EQ(Z_TYPE_P(overflow), IS_STRING);
    EXPECT_EQ(Z_TYPE_P(umax), IS_STRING);
    EXPECT_STREQ(Z_STRVAL_P(umax), "18446744073709551615");
}

// ---------------------------------------------------------------------------
// php_swoole_array_get_value (literal-key macro)
// ---------------------------------------------------------------------------
TEST(PhpPrivate, ArrayGetValueMacro) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), ZEND_STRL("present"), static_cast<zend_long>(9));
    zval *v = nullptr;

    EXPECT_TRUE(php_swoole_array_get_value(Z_ARRVAL_P(arr.ptr()), "present", v));
    ASSERT_NE(v, nullptr);
    EXPECT_EQ(Z_LVAL_P(v), 9);

    EXPECT_FALSE(php_swoole_array_get_value(Z_ARRVAL_P(arr.ptr()), "missing", v));
}

// The macro used to compute the key length with sizeof(str)-1, which is 7 for a
// const char* pointer instead of the real string length. strlen() fixes that.
TEST(PhpPrivate, ArrayGetValueMacroAcceptsPointerKey) {
    ArrGuard arr;
    const char *key = "dynamic_key";
    zend::array_set(arr.ptr(), key, strlen(key), static_cast<zend_long>(5));
    zval *v = nullptr;

    EXPECT_TRUE(php_swoole_array_get_value(Z_ARRVAL_P(arr.ptr()), key, v));
    ASSERT_NE(v, nullptr);
    EXPECT_EQ(Z_LVAL_P(v), 5);
}

// ---------------------------------------------------------------------------
// sw_zend_read_property_ex: undeclared property must not dereference NULL
// ---------------------------------------------------------------------------
TEST(PhpPrivate, ReadPropertyExUndeclaredDoesNotCrash) {
    ZvalGuard obj;
    make_object(obj.ptr());
    zend_string *name = zend_string_init("undeclared_property", 19, false);

    // sw_zend_read_property_ex() now shares sw_zend_read_property_ptr()'s
    // contract: a missing property yields NULL (no stable slot), instead of a
    // pointer to EG(uninitialized_zval) whose UNDEF value could crash callers.
    zval *property = sw_zend_read_property_ex(Z_OBJCE_P(obj.ptr()), obj.ptr(), name, 1);
    EXPECT_EQ(property, nullptr);

    zend_string_release(name);
}

// ---------------------------------------------------------------------------
// sw_zend_read_and_convert_property_array
// ---------------------------------------------------------------------------
TEST(PhpPrivate, ReadAndConvertPropertyArrayCreatesArray) {
    ZvalGuard obj;
    make_object(obj.ptr());

    zval *arr = sw_zend_read_and_convert_property_array(
        Z_OBJCE_P(obj.ptr()), obj.ptr(), ZEND_STRL("items"), 1);
    ASSERT_NE(arr, nullptr);
    EXPECT_TRUE(ZVAL_IS_ARRAY(arr));
    EXPECT_EQ(php_swoole_array_length_safe(arr), 0);

    zend::array_set(arr, ZEND_STRL("k"), static_cast<zend_long>(1));

    // Reading again must preserve the array and its contents.
    zval *again = sw_zend_read_and_convert_property_array(
        Z_OBJCE_P(obj.ptr()), obj.ptr(), ZEND_STRL("items"), 1);
    ASSERT_NE(again, nullptr);
    EXPECT_TRUE(ZVAL_IS_ARRAY(again));
    EXPECT_EQ(php_swoole_array_length_safe(again), 1);
    zval *v = zend::array_get(again, ZEND_STRL("k"));
    ASSERT_NE(v, nullptr);
    EXPECT_EQ(Z_LVAL_P(v), 1);
}

TEST(PhpPrivate, ReadAndConvertPropertyArrayReplacesScalar) {
    ZvalGuard obj;
    make_object(obj.ptr());
    zend::object_set(obj.ptr(), ZEND_STRL("scalar"), "text");

    zval *arr = sw_zend_read_and_convert_property_array(
        Z_OBJCE_P(obj.ptr()), obj.ptr(), ZEND_STRL("scalar"), 1);
    ASSERT_NE(arr, nullptr);
    EXPECT_TRUE(ZVAL_IS_ARRAY(arr));
    EXPECT_EQ(php_swoole_array_length_safe(arr), 0);
}

// ---------------------------------------------------------------------------
// sw_malloc_zval / sw_zval_copy_snapshot / sw_zval_dup / sw_zval_free
// copy_snapshot is a borrowed value copy (no addref, release with efree());
// sw_zval_dup is copy_snapshot + addref (owns a reference, release with
// sw_zval_free). getSocket() uses the latter, pool->ptr the former.
// ---------------------------------------------------------------------------
TEST(PhpPrivate, ZvalCopySnapshotScalar) {
    zval src;
    ZVAL_LONG(&src, 123);
    zval *copy = sw_zval_copy_snapshot(&src);
    ASSERT_NE(copy, nullptr);
    EXPECT_EQ(Z_LVAL_P(copy), 123);
    EXPECT_EQ(Z_TYPE_P(copy), IS_LONG);
    efree(copy);
}

TEST(PhpPrivate, ZvalCopySnapshotBorrowsStringWithoutAddref) {
    zval src;
    ZVAL_STRING(&src, "shared");
    zval *copy = sw_zval_copy_snapshot(&src);
    ASSERT_NE(copy, nullptr);
    EXPECT_EQ(Z_STR_P(copy), Z_STR_P(&src));
    EXPECT_ZVAL_REFCOUNT(&src, 1);  // copy_snapshot does NOT addref
    EXPECT_STREQ(Z_STRVAL_P(copy), "shared");
    efree(copy);  // borrowed: do NOT zval_ptr_dtor, src still owns the string
    EXPECT_ZVAL_REFCOUNT(&src, 1);
    EXPECT_STREQ(Z_STRVAL_P(&src), "shared");
    zval_ptr_dtor(&src);
}

TEST(PhpPrivate, ZvalDupAddsItsOwnReference) {
    zval src;
    ZVAL_STRING(&src, "dup");
    zval *dup = sw_zval_dup(&src);
    ASSERT_NE(dup, nullptr);
    EXPECT_EQ(Z_STR_P(dup), Z_STR_P(&src));
    EXPECT_ZVAL_REFCOUNT(&src, 2);  // sw_zval_dup adds the reference itself
    EXPECT_STREQ(Z_STRVAL_P(dup), "dup");

    // Destroying the original must NOT invalidate the duplicate.
    zval_ptr_dtor(&src);
    EXPECT_ZVAL_REFCOUNT(dup, 1);
    EXPECT_STREQ(Z_STRVAL_P(dup), "dup");
    sw_zval_free(dup);
}

TEST(PhpPrivate, ZvalDupScalarIsSafeToFree) {
    zval src;
    ZVAL_LONG(&src, 7);
    zval *dup = sw_zval_dup(&src);  // Z_TRY_ADDREF is a no-op for scalars
    ASSERT_NE(dup, nullptr);
    EXPECT_EQ(Z_LVAL_P(dup), 7);
    sw_zval_free(dup);
}

// ---------------------------------------------------------------------------
// sw_zend_read_property_ptr / sw_zend_read_property / *_not_null*
// These must return persistent property-table pointers, never a stack/static rv.
// ---------------------------------------------------------------------------
TEST(PhpPrivate, ReadPropertyInitialisesMissingToNull) {
    ZvalGuard obj;
    make_object(obj.ptr());
    zval *property = sw_zend_read_property(Z_OBJCE_P(obj.ptr()), obj.ptr(), ZEND_STRL("fresh"), 1);
    ASSERT_NE(property, nullptr);
    EXPECT_EQ(Z_TYPE_P(property), IS_NULL);

    // A second read sees the same persistent slot.
    zval *again = sw_zend_read_property(Z_OBJCE_P(obj.ptr()), obj.ptr(), ZEND_STRL("fresh"), 1);
    EXPECT_EQ(again, property);
}

TEST(PhpPrivate, ReadPropertyNotNullUndeclaredReturnsNull) {
    ZvalGuard obj;
    make_object(obj.ptr());
    EXPECT_EQ(sw_zend_read_property_not_null(Z_OBJCE_P(obj.ptr()), obj.ptr(), ZEND_STRL("missing"), 1), nullptr);

    zend_string *name = zend_string_init("missing", 7, false);
    EXPECT_EQ(sw_zend_read_property_not_null_ex(Z_OBJCE_P(obj.ptr()), obj.ptr(), name, 1), nullptr);
    zend_string_release(name);
}

TEST(PhpPrivate, ReadPropertyNotNullReturnsPersistentPointer) {
    ZvalGuard obj;
    make_object(obj.ptr());
    zend::object_set(obj.ptr(), ZEND_STRL("k"), "v");

    zval *property = sw_zend_read_property_not_null(Z_OBJCE_P(obj.ptr()), obj.ptr(), ZEND_STRL("k"), 1);
    ASSERT_NE(property, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(property), "v");

    // The pointer must still be valid after further calls (no dangling rv).
    zval *again = sw_zend_read_property_not_null(Z_OBJCE_P(obj.ptr()), obj.ptr(), ZEND_STRL("k"), 1);
    EXPECT_EQ(again, property);
    EXPECT_STREQ(Z_STRVAL_P(again), "v");
}

TEST(PhpPrivate, ReadPropertyPtrDeclaredAndDynamic) {
    ZvalGuard obj;
    make_object(obj.ptr());
    zend::object_set(obj.ptr(), ZEND_STRL("dyn"), static_cast<zend_long>(3));

    zend_string *name = zend_string_init("dyn", 3, false);
    zval *property = sw_zend_read_property_ptr(Z_OBJCE_P(obj.ptr()), obj.ptr(), name, 1);
    ASSERT_NE(property, nullptr);
    EXPECT_EQ(Z_LVAL_P(property), 3);
    zend_string_release(name);

    zend_string *missing = zend_string_init("no_such", 7, false);
    EXPECT_EQ(sw_zend_read_property_ptr(Z_OBJCE_P(obj.ptr()), obj.ptr(), missing, 1), nullptr);
    zend_string_release(missing);
}
