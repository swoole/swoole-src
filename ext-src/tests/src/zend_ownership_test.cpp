#include "test_zend.h"

#include <cstring>
#include <type_traits>

using namespace swoole::test;

// CharPtr and KeyValue own a single buffer / reference and release it in the
// destructor. Copying them used to be implicit and produced a double free; the
// copy operations are now deleted. Assert that at compile time as well.
static_assert(!std::is_copy_constructible<zend::CharPtr>::value, "CharPtr must not be copy-constructible");
static_assert(!std::is_copy_assignable<zend::CharPtr>::value, "CharPtr must not be copy-assignable");
static_assert(!std::is_copy_constructible<zend::KeyValue>::value, "KeyValue must not be copy-constructible");
static_assert(!std::is_copy_assignable<zend::KeyValue>::value, "KeyValue must not be copy-assignable");

// ---------------------------------------------------------------------------
// zend::CharPtr
// ---------------------------------------------------------------------------
TEST(ZendOwnership, CharPtrOwnsOneBuffer) {
    zend::CharPtr p("Hello");
    ASSERT_NE(p.get(), nullptr);
    EXPECT_STREQ(p.get(), "Hello");

    p.assign("World", 5);
    EXPECT_STREQ(p.get(), "World");

    p = "again";  // operator=(const char*)
    EXPECT_STREQ(p.get(), "again");

    p.assign_tolower("MiXeD", 5);
    EXPECT_STREQ(p.get(), "mixed");

    p.assign_tolower("ABC", 3);  // replaces, must not leak the old buffer
    EXPECT_STREQ(p.get(), "abc");

    p.release();
    EXPECT_EQ(p.get(), nullptr);
    p.release();  // idempotent
    EXPECT_EQ(p.get(), nullptr);
}

TEST(ZendOwnership, CharPtrEmptyAndNullSafe) {
    zend::CharPtr p;
    EXPECT_EQ(p.get(), nullptr);
    p.assign("", 0);
    ASSERT_NE(p.get(), nullptr);
    EXPECT_STREQ(p.get(), "");
}

// ---------------------------------------------------------------------------
// zend::KeyValue
// ---------------------------------------------------------------------------
TEST(ZendOwnership, KeyValueBorrowsKeyAndValue) {
    zend_string *key = zend_string_init("k", 1, false);
    zval src;
    ZVAL_STRING(&src, "v");
    ArrGuard arr;

    {
        zend::KeyValue kv(0, key, &src);
        EXPECT_ZSTR_REFCOUNT(key, 2);
        EXPECT_ZVAL_REFCOUNT(&src, 2);

        kv.add_to(arr.ptr());
        zval *got = zend::array_get(arr.ptr(), ZEND_STRL("k"));
        ASSERT_NE(got, nullptr);
        ASSERT_TRUE(ZVAL_IS_STRING(got));
        EXPECT_STREQ(Z_STRVAL_P(got), "v");
    }

    // KeyValue released its copies, but the array still holds one reference
    // (hash_update addrefs the key, add_to addrefs the stored zval).
    EXPECT_ZSTR_REFCOUNT(key, 2);
    EXPECT_ZVAL_REFCOUNT(&src, 2);

    arr.release();
    EXPECT_ZSTR_REFCOUNT(key, 1);
    EXPECT_ZVAL_REFCOUNT(&src, 1);
    zend_string_release(key);
    zval_ptr_dtor(&src);
}

TEST(ZendOwnership, KeyValueNumericIndexAndNullKey) {
    zval src;
    ZVAL_LONG(&src, 7);
    ArrGuard arr;

    {
        zend::KeyValue kv(3, nullptr, &src);
        kv.add_to(arr.ptr());
    }

    zval *got = zend::array_get(arr.ptr(), 3);
    ASSERT_NE(got, nullptr);
    EXPECT_EQ(Z_LVAL_P(got), 7);
}

// ---------------------------------------------------------------------------
// zend_string_append: consumes one reference, returns the (possibly new) pointer
// ---------------------------------------------------------------------------
TEST(ZendOwnership, StringAppendMultipleParts) {
    zend_string *s = zend_string_init("a", 1, false);
    zend_string *r = zend_string_append(s, ZEND_STRL("b"), ZEND_STRL("cd"));
    EXPECT_EQ(ZSTR_LEN(r), 4u);
    EXPECT_STREQ(ZSTR_VAL(r), "abcd");
    zend_string_release(r);  // s is consumed; do not release it again
}

TEST(ZendOwnership, StringAppendEmptyPartReturnsSamePointer) {
    zend_string *s = zend_string_init("x", 1, false);
    zend_string *r = zend_string_append(s, "", 0);
    EXPECT_EQ(r, s);
    EXPECT_EQ(ZSTR_LEN(r), 1u);
    zend_string_release(r);
}

TEST(ZendOwnership, StringAppendSelf) {
    zend_string *s = zend_string_init("abc", 3, false);
    // The source points into str itself; append must survive the reallocation.
    zend_string *r = zend_string_append(s, ZSTR_VAL(s), ZSTR_LEN(s));
    EXPECT_EQ(ZSTR_LEN(r), 6u);
    EXPECT_STREQ(ZSTR_VAL(r), "abcabc");
    zend_string_release(r);
}

TEST(ZendOwnership, StringAppendMixedSelfAndExternal) {
    zend_string *s = zend_string_init("xy", 2, false);
    const char *external = "Z";
    zend_string *r = zend_string_append(s, ZSTR_VAL(s), 1, external, 1);
    EXPECT_EQ(ZSTR_LEN(r), 4u);
    EXPECT_STREQ(ZSTR_VAL(r), "xyxZ");
    zend_string_release(r);
}

// ---------------------------------------------------------------------------
// sw_zend_string_recycle
// ---------------------------------------------------------------------------
TEST(ZendOwnership, StringRecycleShrinksAndTerminates) {
    zend_string *s = zend_string_alloc(64, false);
    memcpy(ZSTR_VAL(s), "hello", 5);
    ZSTR_LEN(s) = 64;

    zend_string *r = sw_zend_string_recycle(s, 64, 5);
    EXPECT_EQ(ZSTR_LEN(r), 5u);
    EXPECT_STREQ(ZSTR_VAL(r), "hello");
    EXPECT_EQ(ZSTR_VAL(r)[5], '\0');
    zend_string_release(r);
}

TEST(ZendOwnership, StringRecycleEqualLengthKeepsPointer) {
    zend_string *s = zend_string_init("same", 4, false);
    zend_string *r = sw_zend_string_recycle(s, 4, 4);
    EXPECT_EQ(r, s);
    EXPECT_STREQ(ZSTR_VAL(r), "same");
    zend_string_release(r);
}

TEST(ZendOwnership, StringRecycleReallocsLargeBuffer) {
    const size_t big = swoole_pagesize() * 2 + 64;
    zend_string *s = zend_string_alloc(big, false);
    memset(ZSTR_VAL(s), 'x', big);
    ZSTR_LEN(s) = big;

    zend_string *r = sw_zend_string_recycle(s, big, 4);
    EXPECT_EQ(ZSTR_LEN(r), 4u);
    EXPECT_EQ(ZSTR_VAL(r)[4], '\0');
    zend_string_release(r);
}
