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
    EXPECT_FALSE(ZVAL_IS_FALSE(&v));

    ZVAL_FALSE(&v);
    EXPECT_TRUE(ZVAL_IS_FALSE(&v));
    EXPECT_TRUE(ZVAL_IS_BOOL(&v));
    EXPECT_FALSE(ZVAL_IS_TRUE(&v));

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
// zend::array_count (caller guarantees a non-NULL array zval)
// ---------------------------------------------------------------------------
TEST(PhpPrivate, ArrayCount) {
    ArrGuard arr;
    EXPECT_EQ(zend::array_count(arr.ptr()), 0);
    zend::array_set(arr.ptr(), ZEND_STRL("a"), static_cast<zend_long>(1));
    EXPECT_EQ(zend::array_count(arr.ptr()), 1);
    zend::array_set(arr.ptr(), ZEND_STRL("b"), static_cast<zend_long>(2));
    EXPECT_EQ(zend::array_count(arr.ptr()), 2);
}

// ---------------------------------------------------------------------------
// zend::array_count_safe (NULL and non-array inputs return 0)
// ---------------------------------------------------------------------------
TEST(PhpPrivate, ArrayCountSafe) {
    zval scalar;
    ZVAL_LONG(&scalar, 1);
    EXPECT_EQ(zend::array_count_safe(&scalar), 0);
    EXPECT_EQ(zend::array_count_safe(nullptr), 0);

    zval undef;
    ZVAL_UNDEF(&undef);
    EXPECT_EQ(zend::array_count_safe(&undef), 0);

    ArrGuard arr;
    EXPECT_EQ(zend::array_count_safe(arr.ptr()), 0);
    zend::array_set(arr.ptr(), ZEND_STRL("a"), static_cast<zend_long>(1));
    zend::array_set(arr.ptr(), ZEND_STRL("b"), static_cast<zend_long>(2));
    EXPECT_EQ(zend::array_count_safe(arr.ptr()), 2);
}

// ---------------------------------------------------------------------------
// swoole::get_setting
// ---------------------------------------------------------------------------
TEST(PhpPrivate, GetSettingLiteralKey) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), ZEND_STRL("present"), static_cast<zend_long>(9));
    zval *v = nullptr;

    EXPECT_TRUE(swoole::get_setting(Z_ARRVAL_P(arr.ptr()), "present", v));
    ASSERT_NE(v, nullptr);
    EXPECT_EQ(Z_LVAL_P(v), 9);

    EXPECT_FALSE(swoole::get_setting(Z_ARRVAL_P(arr.ptr()), "missing", v));
    EXPECT_EQ(v, nullptr);
}

// Pointer keys must use their actual length, not sizeof(pointer) - 1.
TEST(PhpPrivate, GetSettingAcceptsPointerKey) {
    ArrGuard arr;
    const char *key = "dynamic_key";
    zend::array_set(arr.ptr(), key, strlen(key), static_cast<zend_long>(5));
    zval *v = nullptr;

    EXPECT_TRUE(swoole::get_setting(Z_ARRVAL_P(arr.ptr()), key, v));
    ASSERT_NE(v, nullptr);
    EXPECT_EQ(Z_LVAL_P(v), 5);
}

TEST(PhpPrivate, GetSettingDistinguishesMissingNullAndFalsyValues) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), ZEND_STRL("null_value"), nullptr);
    zend::array_set(arr.ptr(), ZEND_STRL("false_value"), false);
    zend::array_set(arr.ptr(), ZEND_STRL("zero"), 0);
    zend::array_set(arr.ptr(), ZEND_STRL("empty_string"), "");
    const HashTable *settings = Z_ARRVAL_P(arr.ptr());
    zval *null_value = zend_hash_str_find(settings, ZEND_STRL("null_value"));
    ASSERT_NE(null_value, nullptr);
    EXPECT_EQ(Z_TYPE_P(null_value), IS_NULL);
    EXPECT_EQ(zend_hash_str_find(settings, ZEND_STRL("absent")), nullptr);

    zval *value = nullptr;
    EXPECT_FALSE(swoole::get_setting(settings, "null_value", value));
    EXPECT_EQ(value, null_value);
    EXPECT_TRUE(swoole::get_setting(settings, "false_value", value));
    EXPECT_EQ(Z_TYPE_P(value), IS_FALSE);
    EXPECT_TRUE(swoole::get_setting(settings, "zero", value));
    EXPECT_EQ(Z_TYPE_P(value), IS_LONG);
    EXPECT_EQ(Z_LVAL_P(value), 0);
    EXPECT_TRUE(swoole::get_setting(settings, "empty_string", value));
    EXPECT_EQ(Z_TYPE_P(value), IS_STRING);
    EXPECT_EQ(Z_STRLEN_P(value), 0u);
    EXPECT_FALSE(swoole::get_setting(settings, "absent", value));
    EXPECT_EQ(value, nullptr);

    EXPECT_TRUE(swoole::get_setting(settings, "null_value", value) || swoole::get_setting(settings, "zero", value));
    EXPECT_EQ(Z_LVAL_P(value), 0);
}

TEST(PhpPrivate, GetSettingBorrowsWithoutDereferencingOrRetainingValues) {
    ArrGuard arr;
    ZstrGuard text("borrowed setting");
    zend::array_set(arr.ptr(), ZEND_STRL("text"), text.get());
    zval *value = nullptr;
    EXPECT_ZSTR_REFCOUNT(text.get(), 2);
    ASSERT_TRUE(swoole::get_setting(Z_ARRVAL_P(arr.ptr()), "text", value));
    EXPECT_EQ(Z_STR_P(value), text.get());
    EXPECT_ZSTR_REFCOUNT(text.get(), 2);

    ZvalGuard reference;
    ZVAL_NULL(reference.ptr());
    ZVAL_MAKE_REF(reference.ptr());
    zend::array_set(arr.ptr(), ZEND_STRL("reference"), reference.ptr());
    EXPECT_FALSE(swoole::get_setting(Z_ARRVAL_P(arr.ptr()), "reference", value));
    EXPECT_EQ(Z_TYPE_P(value), IS_REFERENCE);
    EXPECT_EQ(Z_TYPE_P(Z_REFVAL_P(value)), IS_NULL);
    EXPECT_ZVAL_REFCOUNT(reference.ptr(), 2);
    ZVAL_FALSE(Z_REFVAL_P(reference.ptr()));
    EXPECT_TRUE(swoole::get_setting(Z_ARRVAL_P(arr.ptr()), "reference", value));
    EXPECT_EQ(Z_TYPE_P(value), IS_REFERENCE);
    EXPECT_EQ(Z_TYPE_P(Z_REFVAL_P(value)), IS_FALSE);
    EXPECT_ZVAL_REFCOUNT(reference.ptr(), 2);
}

TEST(PhpPrivate, GetSettingEvaluatesArgumentsOnce) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), ZEND_STRL("option"), true);
    int table_calls = 0, key_calls = 0, output_calls = 0;
    zval *value = nullptr;
    auto table = [&]() {
        ++table_calls;
        return Z_ARRVAL_P(arr.ptr());
    };
    auto key = [&]() {
        ++key_calls;
        return "option";
    };
    auto output = [&]() -> zval *& {
        ++output_calls;
        return value;
    };
    EXPECT_TRUE(swoole::get_setting(table(), key(), output()));
    EXPECT_EQ(table_calls, 1);
    EXPECT_EQ(key_calls, 1);
    EXPECT_EQ(output_calls, 1);
    EXPECT_EQ(Z_TYPE_P(value), IS_TRUE);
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

