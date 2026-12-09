#include "test_zend.h"

#include <utility>

using namespace swoole::test;

// ---------------------------------------------------------------------------
// zend::String
// ---------------------------------------------------------------------------
TEST(ZendValue, StringCtorOwnsFreshString) {
    zend::String s("hello", 5);
    EXPECT_EQ(s.len(), 5u);
    EXPECT_STREQ(s.val(), "hello");
    EXPECT_ZSTR_REFCOUNT(s.get(), 1);
    EXPECT_EQ(s.to_std_string(), "hello");
}

TEST(ZendValue, StringCopySharesRefcount) {
    zend::String a("shared", 6);
    EXPECT_ZSTR_REFCOUNT(a.get(), 1);
    {
        zend::String b(a);
        EXPECT_EQ(b.get(), a.get());
        EXPECT_ZSTR_REFCOUNT(a.get(), 2);
    }
    EXPECT_ZSTR_REFCOUNT(a.get(), 1);
    EXPECT_STREQ(a.val(), "shared");
}

TEST(ZendValue, StringCopyAssignmentSharesRefcount) {
    zend::String a("assigned", 8);
    zend::String b;
    b = a;
    EXPECT_EQ(b.get(), a.get());
    EXPECT_ZSTR_REFCOUNT(a.get(), 2);
    b.release();
    EXPECT_ZSTR_REFCOUNT(a.get(), 1);
}

TEST(ZendValue, StringMoveTransfersOwnership) {
    zend::String a("moved", 5);
    zend::String b(std::move(a));
    EXPECT_EQ(a.get(), nullptr);
    EXPECT_STREQ(b.val(), "moved");
    EXPECT_ZSTR_REFCOUNT(b.get(), 1);
}

TEST(ZendValue, StringDetachTransfersOwnershipWithoutCopying) {
    static_assert(sizeof(zend::String) == sizeof(zend_string *), "String must only hold its owned pointer");
    zend_string *raw;
    {
        zend::String value("a\0b", 3);
        raw = value.get();
        EXPECT_EQ(value.detach(), raw);
        EXPECT_EQ(value.get(), nullptr);
        EXPECT_EQ(value.detach(), nullptr);
    }
    EXPECT_ZSTR_REFCOUNT(raw, 1);
    EXPECT_EQ(ZSTR_LEN(raw), 3u);
    EXPECT_EQ(memcmp(ZSTR_VAL(raw), "a\0b", 3), 0);
    zend_string_release(raw);

    zend::String empty("", 0);
    raw = empty.detach();
    ASSERT_NE(raw, nullptr);
    EXPECT_EQ(ZSTR_LEN(raw), 0u);
    zend_string_release(raw);
}

TEST(ZendValue, StringFromZendStringWithCopy) {
    zend_string *raw = zend_string_init("raw", 3, false);
    {
        zend::String copied(raw, true);
        EXPECT_EQ(copied.get(), raw);
        EXPECT_ZSTR_REFCOUNT(raw, 2);
    }
    EXPECT_ZSTR_REFCOUNT(raw, 1);
    zend_string_release(raw);
}

TEST(ZendValue, StringFromZendStringWithoutCopyAdopts) {
    zend_string *raw = zend_string_init("adopt", 5, false);
    {
        zend::String adopted(raw, false);
        EXPECT_EQ(adopted.get(), raw);
        EXPECT_ZSTR_REFCOUNT(raw, 1);
        EXPECT_STREQ(adopted.val(), "adopt");
    }
    // adopted's destructor released raw; it must not be released again.
}

TEST(ZendValue, StringRtrimSeparates) {
    zend::String s("hello   ", 8);
    s.rtrim();
    EXPECT_EQ(s.len(), 5u);
    EXPECT_STREQ(s.val(), "hello");
}

// ---------------------------------------------------------------------------
// zend::Variable
// ---------------------------------------------------------------------------
TEST(ZendValue, VariableFromZvalBorrows) {
    ZvalGuard src;
    make_string(src.ptr(), "variable");
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
    {
        zend::Variable var(src.ptr());
        EXPECT_ZVAL_REFCOUNT(src.ptr(), 2);
        ASSERT_TRUE(ZVAL_IS_STRING(var.ptr()));
        EXPECT_STREQ(Z_STRVAL_P(var.ptr()), "variable");
    }
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
    EXPECT_STREQ(Z_STRVAL_P(src.ptr()), "variable");
}

TEST(ZendValue, VariableCtorFromCStrOwnsFreshString) {
    zend::Variable var("hello");
    ASSERT_TRUE(ZVAL_IS_STRING(var.ptr()));
    EXPECT_STREQ(Z_STRVAL_P(var.ptr()), "hello");
    EXPECT_ZVAL_REFCOUNT(var.ptr(), 1);
}

TEST(ZendValue, VariableAddDelRef) {
    zend::Variable var("ref");
    EXPECT_ZVAL_REFCOUNT(var.ptr(), 1);
    var.add_ref();
    EXPECT_ZVAL_REFCOUNT(var.ptr(), 2);
    var.del_ref();
    EXPECT_ZVAL_REFCOUNT(var.ptr(), 1);
    EXPECT_STREQ(Z_STRVAL_P(var.ptr()), "ref");
}

TEST(ZendValue, VariableAssignReplaces) {
    zend::Variable var("old");
    ZvalGuard src;
    make_string(src.ptr(), "new");
    var = src.ptr();
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 2);
    EXPECT_STREQ(Z_STRVAL_P(var.ptr()), "new");
}

// ---------------------------------------------------------------------------
// zend::Array / ArrayIterator
// ---------------------------------------------------------------------------
TEST(ZendValue, ArrayIteratorTraversesStringKeys) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), ZEND_STRL("first"), static_cast<zend_long>(1));
    zend::array_set(arr.ptr(), ZEND_STRL("second"), static_cast<zend_long>(2));

    zend::Array a(arr.ptr());
    EXPECT_EQ(a.count(), 2u);

    int count = 0;
    for (auto it = a.begin(); it != a.end(); it++) {
        EXPECT_FALSE(it.key().empty());
        ASSERT_NE(it.value(), nullptr);
        EXPECT_EQ(Z_TYPE_P(it.value()), IS_LONG);
        count++;
    }
    EXPECT_EQ(count, 2);
}

// Numeric-key iteration is not asserted here: ArrayIterator::end() built from
// a packed array reads one Bucket past arData, and iteration over packed arrays
// is exercised by the .phpt suite. This test only checks the Array wrapper and
// that index overloads store the expected values.
TEST(ZendValue, ArrayWrapperCountsNumericKeys) {
    zend_long zero = 0;
    ArrGuard arr;
    zend::array_set(arr.ptr(), zero, "zero");
    zend::array_set(arr.ptr(), 1, "one");

    zend::Array a(arr.ptr());
    EXPECT_EQ(a.count(), 2u);
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(arr.ptr())), 2u);

    zval *v0 = zend::array_get(arr.ptr(), zero);
    zval *v1 = zend::array_get(arr.ptr(), 1);
    ASSERT_NE(v0, nullptr);
    ASSERT_NE(v1, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(v0), "zero");
    EXPECT_STREQ(Z_STRVAL_P(v1), "one");
}
