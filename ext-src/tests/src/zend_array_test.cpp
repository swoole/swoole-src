#include "test_zend.h"

using zend::known_strings;
using namespace swoole::test;

TEST(ZendArray, ArrayExistsDistinguishesMissingNullAndTypedKeys) {
    ArrGuard arr;
    zend_ulong zero = 0;
    zend::array_set(arr.ptr(), known_strings.Host, nullptr);
    zend::array_set(arr.ptr(), ZEND_STRL("binary\0key"), false);
    zend::array_set(arr.ptr(), zero, 7);
    EXPECT_TRUE(zend::array_exists(arr.ptr(), known_strings.Host));
    EXPECT_TRUE(zend::array_exists(arr.ptr(), ZEND_STRL("host")));
    EXPECT_TRUE(zend::array_exists(arr.ptr(), ZEND_STRL("binary\0key")));
    EXPECT_TRUE(zend::array_exists(arr.ptr(), zero));
    EXPECT_FALSE(zend::array_exists(arr.ptr(), ZEND_STRL("0")));
    EXPECT_FALSE(zend::array_exists(arr.ptr(), known_strings.Port));
    EXPECT_FALSE(zend::array_exists(arr.ptr(), static_cast<zend_ulong>(1)));
}

TEST(ZendArray, ArrayAddPreservesScalarTypesAndBinaryStrings) {
    ArrGuard arr;
    ASSERT_TRUE(zend::array_add(arr.ptr(), 0));
    ASSERT_TRUE(zend::array_add(arr.ptr(), uint32_t{42}));
    ASSERT_TRUE(zend::array_add(arr.ptr(), true));
    ASSERT_TRUE(zend::array_add(arr.ptr(), 1.25f));
    ASSERT_TRUE(zend::array_add(arr.ptr(), nullptr));
    ASSERT_TRUE(zend::array_add(arr.ptr(), "a\0b", 3));
    ASSERT_TRUE(zend::array_add(arr.ptr(), "text"));
    zend_ulong index = 0;
    EXPECT_EQ(Z_TYPE_P(zend::array_get(arr.ptr(), index)), IS_LONG);
    EXPECT_EQ(Z_LVAL_P(zend::array_get(arr.ptr(), index++)), 0);
    EXPECT_EQ(Z_LVAL_P(zend::array_get(arr.ptr(), index++)), 42);
    EXPECT_EQ(Z_TYPE_P(zend::array_get(arr.ptr(), index++)), IS_TRUE);
    EXPECT_DOUBLE_EQ(Z_DVAL_P(zend::array_get(arr.ptr(), index++)), 1.25);
    EXPECT_EQ(Z_TYPE_P(zend::array_get(arr.ptr(), index++)), IS_NULL);
    zval *binary = zend::array_get(arr.ptr(), index++);
    ASSERT_EQ(Z_TYPE_P(binary), IS_STRING);
    EXPECT_EQ(Z_STRLEN_P(binary), 3u);
    EXPECT_EQ(memcmp(Z_STRVAL_P(binary), "a\0b", 3), 0);
    EXPECT_STREQ(Z_STRVAL_P(zend::array_get(arr.ptr(), index)), "text");
}

TEST(ZendArray, ArrayAddStringBorrowsAndAdoptTransfers) {
    ArrGuard arr;
    ZstrGuard borrowed("borrowed");
    ASSERT_TRUE(zend::array_add(arr.ptr(), borrowed.get()));
    EXPECT_ZSTR_REFCOUNT(borrowed.get(), 2);

    zend_string *owned = zend_string_init("owned", 5, false);
    ASSERT_TRUE(zend::array_add_adopt(arr.ptr(), owned));
    EXPECT_ZSTR_REFCOUNT(owned, 1);
    zend_ulong index = 1;
    EXPECT_EQ(Z_STR_P(zend::array_get(arr.ptr(), index)), owned);

    zval nested;
    array_init(&nested);
    ASSERT_TRUE(zend::array_add_adopt(arr.ptr(), &nested));
    EXPECT_ZVAL_REFCOUNT(&nested, 1);
    arr.release();
    EXPECT_ZSTR_REFCOUNT(borrowed.get(), 1);
}

TEST(ZendArray, ArrayAddOverflowReleasesAdoptedValuesAndPreservesBorrowedOnes) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), static_cast<zend_ulong>(ZEND_LONG_MAX), true);
    ZstrGuard value("still alive");
    EXPECT_FALSE(zend::array_add(arr.ptr(), value.get()));
    EXPECT_ZSTR_REFCOUNT(value.get(), 1);

    zval borrowed;
    ZVAL_STR_COPY(&borrowed, value.get());
    EXPECT_FALSE(zend::array_add(arr.ptr(), &borrowed));
    EXPECT_ZSTR_REFCOUNT(value.get(), 2);
    zval_ptr_dtor(&borrowed);
    EXPECT_ZSTR_REFCOUNT(value.get(), 1);

    EXPECT_FALSE(zend::array_add_adopt(arr.ptr(), zend_string_copy(value.get())));
    EXPECT_ZSTR_REFCOUNT(value.get(), 1);
    zval adopted;
    ZVAL_STR_COPY(&adopted, value.get());
    EXPECT_FALSE(zend::array_add_adopt(arr.ptr(), &adopted));
    EXPECT_ZSTR_REFCOUNT(value.get(), 1);
    EXPECT_EQ(zend::array_count(arr.ptr()), 1u);
}

TEST(ZendArray, ArraySetAdoptLiteralKeyTakesDetachedString) {
    ArrGuard arr;
    zend::String value("a\0b", 3);
    zend_string *raw = value.get();
    zend::array_set_adopt(arr.ptr(), ZEND_STRL("key"), value.detach());
    EXPECT_EQ(value.get(), nullptr);
    zval *stored = zend::array_get(arr.ptr(), ZEND_STRL("key"));
    EXPECT_EQ(Z_STR_P(stored), raw);
    EXPECT_ZSTR_REFCOUNT(raw, 1);
    EXPECT_EQ(Z_STRLEN_P(stored), 3u);
}

TEST(ZendArray, KnownKeyAndZeroIndexRemainDistinct) {
    zend_long zero = 0;
    ArrGuard arr;
    zend_string *key = known_strings.Host;
    zend::array_set(arr.ptr(), key, "named");
    zend::array_set(arr.ptr(), zero, "indexed");
    ASSERT_NE(zend::array_get(arr.ptr(), key), nullptr);
    ASSERT_NE(zend::array_get(arr.ptr(), zero), nullptr);
    EXPECT_STREQ(Z_STRVAL_P(zend::array_get(arr.ptr(), key)), "named");
    EXPECT_STREQ(Z_STRVAL_P(zend::array_get(arr.ptr(), zero)), "indexed");

    zend::array_unset(arr.ptr(), key);
    EXPECT_EQ(zend::array_get(arr.ptr(), key), nullptr);
    EXPECT_NE(zend::array_get(arr.ptr(), zero), nullptr);
    zend::array_unset(arr.ptr(), zero);
    EXPECT_EQ(zend::array_get(arr.ptr(), zero), nullptr);
}

// ---------------------------------------------------------------------------
// array_set(zend_string* key, ...): known_strings field path. Ownership must
// match the const char* key overloads exactly.
// ---------------------------------------------------------------------------
TEST(ZendArray, ArraySetZendStringKeyOwnership) {
    ArrGuard arr;

    ZvalGuard src;
    make_string(src.ptr(), "hello");
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
    zend_string *key = zend_string_init("key", 3, 0);
    zend::array_set(arr.ptr(), key, src.ptr());
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 2);
    arr.release();
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
    zend_string_release(key);

    ArrGuard arr2;
    ZstrGuard str("known");
    zend_string *key2 = zend_string_init("type", 4, 0);
    zend::array_set(arr2.ptr(), key2, str.get());
    EXPECT_ZSTR_REFCOUNT(str.get(), 2);
    arr2.release();
    EXPECT_ZSTR_REFCOUNT(str.get(), 1);
    zend_string_release(key2);
}

TEST(ZendArray, ArraySetZendStringKeyValues) {
    ArrGuard arr;
    zend_string *k_code = zend_string_init("code", 4, 0);
    zend_string *k_flags = zend_string_init("flags", 5, 0);
    zend_string *k_port = zend_string_init("port", 4, 0);
    zend_string *k_host = zend_string_init("host", 4, 0);
    zend_string *k_path = zend_string_init("path", 4, 0);
    zend::array_set(arr.ptr(), k_code, static_cast<zend_long>(42));
    zend::array_set(arr.ptr(), k_flags, true);
    zend::array_set(arr.ptr(), k_port, 3.5);
    zend::array_set(arr.ptr(), k_host, nullptr);
    zend::array_set(arr.ptr(), k_path, "text", 4);
    zend_string_release(k_code);
    zend_string_release(k_flags);
    zend_string_release(k_port);
    zend_string_release(k_host);
    zend_string_release(k_path);

    zval *l = zend::array_get(arr.ptr(), ZEND_STRL("code"));
    zval *b = zend::array_get(arr.ptr(), ZEND_STRL("flags"));
    zval *d = zend::array_get(arr.ptr(), ZEND_STRL("port"));
    zval *n = zend::array_get(arr.ptr(), ZEND_STRL("host"));
    zval *sval = zend::array_get(arr.ptr(), ZEND_STRL("path"));
    ASSERT_NE(l, nullptr);
    ASSERT_NE(b, nullptr);
    ASSERT_NE(d, nullptr);
    ASSERT_NE(n, nullptr);
    ASSERT_NE(sval, nullptr);
    EXPECT_EQ(Z_LVAL_P(l), 42);
    EXPECT_TRUE(Z_TYPE_P(b) == IS_TRUE);
    EXPECT_DOUBLE_EQ(Z_DVAL_P(d), 3.5);
    EXPECT_TRUE(Z_TYPE_P(n) == IS_NULL);
    EXPECT_STREQ(Z_STRVAL_P(sval), "text");
}

// ---------------------------------------------------------------------------
// array_set(zval*) : BORROW, +1
// add_assoc_zval_ex() adopts, so the wrapper must add the reference.
// ---------------------------------------------------------------------------
TEST(ZendArray, ArraySetZvalBorrow) {
    ArrGuard arr;
    ZvalGuard src;
    make_string(src.ptr(), "hello");

    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
    zend::array_set(arr.ptr(), ZEND_STRL("key"), src.ptr());

    zval *got = zend::array_get(arr.ptr(), ZEND_STRL("key"));
    ASSERT_NE(got, nullptr);
    ASSERT_TRUE(ZVAL_IS_STRING(got));
    EXPECT_EQ(Z_STR_P(got), Z_STR_P(src.ptr()));
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 2);

    arr.release();
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
    EXPECT_STREQ(Z_STRVAL_P(src.ptr()), "hello");
}

// ---------------------------------------------------------------------------
// array_set(zend_string*) : BORROW, +1  (#6525)
// add_assoc_str_ex() adopts the string, so a missing zend_string_copy() here
// makes the array destroy the caller's string -> use-after-free.
// ---------------------------------------------------------------------------
TEST(ZendArray, ArraySetZendStringBorrow) {
    ArrGuard arr;
    ZstrGuard str("cookie");

    EXPECT_ZSTR_REFCOUNT(str.get(), 1);
    zend::array_set(arr.ptr(), ZEND_STRL("key"), str.get());

    zval *got = zend::array_get(arr.ptr(), ZEND_STRL("key"));
    ASSERT_NE(got, nullptr);
    ASSERT_TRUE(ZVAL_IS_STRING(got));
    EXPECT_EQ(Z_STR_P(got), str.get());
    EXPECT_ZSTR_REFCOUNT(str.get(), 2);

    arr.release();
    EXPECT_ZSTR_REFCOUNT(str.get(), 1);
    EXPECT_STREQ(ZSTR_VAL(str.get()), "cookie");
}

// ---------------------------------------------------------------------------
// COPY overloads: the array owns a freshly created value.
// ---------------------------------------------------------------------------
TEST(ZendArray, ArraySetConstCharLenIsCopy) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), ZEND_STRL("key"), "hello", 5);

    zval *got = zend::array_get(arr.ptr(), ZEND_STRL("key"));
    ASSERT_NE(got, nullptr);
    ASSERT_TRUE(ZVAL_IS_STRING(got));
    EXPECT_STREQ(Z_STRVAL_P(got), "hello");
    EXPECT_EQ(Z_STRLEN_P(got), 5u);
}

TEST(ZendArray, ArraySetConstCharIsCopy) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), ZEND_STRL("key"), "world");

    zval *got = zend::array_get(arr.ptr(), ZEND_STRL("key"));
    ASSERT_NE(got, nullptr);
    ASSERT_TRUE(ZVAL_IS_STRING(got));
    EXPECT_STREQ(Z_STRVAL_P(got), "world");
}

TEST(ZendArray, ArraySetScalarOverloads) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), ZEND_STRL("b"), true);
    zend::array_set(arr.ptr(), ZEND_STRL("l"), static_cast<zend_long>(42));
    zend::array_set(arr.ptr(), ZEND_STRL("d"), 3.5);
    zend::array_set(arr.ptr(), ZEND_STRL("n"), nullptr);

    zval *b = zend::array_get(arr.ptr(), ZEND_STRL("b"));
    zval *l = zend::array_get(arr.ptr(), ZEND_STRL("l"));
    zval *d = zend::array_get(arr.ptr(), ZEND_STRL("d"));
    zval *n = zend::array_get(arr.ptr(), ZEND_STRL("n"));
    ASSERT_NE(b, nullptr);
    ASSERT_NE(l, nullptr);
    ASSERT_NE(d, nullptr);
    ASSERT_NE(n, nullptr);
    EXPECT_EQ(Z_TYPE_P(b), IS_TRUE);
    EXPECT_EQ(Z_LVAL_P(l), 42);
    EXPECT_DOUBLE_EQ(Z_DVAL_P(d), 3.5);
    EXPECT_EQ(Z_TYPE_P(n), IS_NULL);
}

// ---------------------------------------------------------------------------
// index variants keep the same BORROW / COPY split.
// ---------------------------------------------------------------------------
TEST(ZendArray, ArraySetIndexZvalBorrow) {
    ArrGuard arr;
    ZvalGuard src;
    make_string(src.ptr(), "idx");

    zend::array_set(arr.ptr(), 7, src.ptr());
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 2);

    zval *got = zend::array_get(arr.ptr(), 7);
    ASSERT_NE(got, nullptr);
    EXPECT_EQ(Z_STR_P(got), Z_STR_P(src.ptr()));

    arr.release();
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
}

TEST(ZendArray, ArraySetIndexZendStringBorrow) {
    ArrGuard arr;
    ZstrGuard str("zstr");

    zend::array_set(arr.ptr(), 8, str.get());
    EXPECT_ZSTR_REFCOUNT(str.get(), 2);

    zval *got = zend::array_get(arr.ptr(), 8);
    ASSERT_NE(got, nullptr);
    EXPECT_EQ(Z_STR_P(got), str.get());

    arr.release();
    EXPECT_ZSTR_REFCOUNT(str.get(), 1);
}

TEST(ZendArray, ArraySetIndexCopyOverloads) {
    ArrGuard arr;
    zend::array_set(arr.ptr(), 9, "text");
    zend::array_set(arr.ptr(), 10, static_cast<zend_long>(99));
    zend::array_set(arr.ptr(), 11, false);

    zval *s = zend::array_get(arr.ptr(), 9);
    zval *l = zend::array_get(arr.ptr(), 10);
    zval *b = zend::array_get(arr.ptr(), 11);
    ASSERT_NE(s, nullptr);
    ASSERT_NE(l, nullptr);
    ASSERT_NE(b, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(s), "text");
    EXPECT_EQ(Z_LVAL_P(l), 99);
    EXPECT_EQ(Z_TYPE_P(b), IS_FALSE);
}

// ---------------------------------------------------------------------------
// array_add(zval*) : BORROW, +1
// ---------------------------------------------------------------------------
TEST(ZendArray, ArrayAddBorrow) {
    zend_long zero = 0;
    ArrGuard arr;
    ZvalGuard src;
    make_string(src.ptr(), "tail");

    zend::array_add(arr.ptr(), src.ptr());
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 2);

    zval *got = zend::array_get(arr.ptr(), zero);
    ASSERT_NE(got, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(got), "tail");

    arr.release();
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
}

// ---------------------------------------------------------------------------
// array_set_adopt : ADOPT, 0. The array takes the only reference.
// ---------------------------------------------------------------------------
TEST(ZendArray, ArraySetAdopt) {
    ArrGuard arr;
    zval src;
    ZVAL_STRING(&src, "owned");

    EXPECT_ZVAL_REFCOUNT(&src, 1);
    zend::array_set_adopt(arr.ptr(), ZEND_STRL("key"), &src);
    EXPECT_ZVAL_REFCOUNT(&src, 1);

    zval *got = zend::array_get(arr.ptr(), ZEND_STRL("key"));
    ASSERT_NE(got, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(got), "owned");
    // arr's destructor releases the adopted value; src must NOT be destroyed.
}

TEST(ZendArray, ArraySetAdoptNamedStringReleasesReplacedValue) {
    ArrGuard arr;
    ZstrGuard key("owned");
    ZvalGuard previous;
    make_string(previous.ptr(), "previous");
    zend::array_set(arr.ptr(), key.get(), previous.ptr());
    EXPECT_ZVAL_REFCOUNT(previous.ptr(), 2);

    zend_string *value = zend_string_init("replacement", 11, false);
    zend::array_set_adopt(arr.ptr(), key.get(), value);
    EXPECT_ZVAL_REFCOUNT(previous.ptr(), 1);
    EXPECT_ZSTR_REFCOUNT(value, 1);
    EXPECT_EQ(Z_STR_P(zend::array_get(arr.ptr(), key.get())), value);
}

TEST(ZendArray, ArraySetAdoptNamedZvalKeepsSingleOwnership) {
    ArrGuard arr;
    ZstrGuard key("nested");
    zval value;
    array_init(&value);
    zend::array_set(&value, ZEND_STRL("field"), "value");
    zend::array_set_adopt(arr.ptr(), key.get(), &value);
    EXPECT_ZVAL_REFCOUNT(&value, 1);
    ZvalGuard alias;
    ZVAL_COPY(alias.ptr(), &value);
    arr.release();
    EXPECT_ZVAL_REFCOUNT(alias.ptr(), 1);
    EXPECT_STREQ(Z_STRVAL_P(zend::array_get(alias.ptr(), ZEND_STRL("field"))), "value");
}

// ---------------------------------------------------------------------------
// array_add_or_merge : ADOPT, 0 (implicit). Both the first add and the merge
// path move new_element by value via zend_hash_*_add / ZVAL_COPY_VALUE.
// ---------------------------------------------------------------------------
TEST(ZendArray, ArrayAddOrMergeAdoptsFirst) {
    ArrGuard arr;
    zval first;
    ZVAL_STRING(&first, "a");

    zend::array_add_or_merge(arr.ptr(), ZEND_STRL("k"), &first);
    zval *got = zend::array_get(arr.ptr(), ZEND_STRL("k"));
    ASSERT_NE(got, nullptr);
    ASSERT_TRUE(ZVAL_IS_STRING(got));
    EXPECT_STREQ(Z_STRVAL_P(got), "a");
    // arr owns first now; do NOT destroy it here.
}

TEST(ZendArray, ArrayAddOrMergeMergesSecond) {
    zend_long zero = 0;
    ArrGuard arr;
    zval first;
    zval second;
    ZVAL_STRING(&first, "a");
    ZVAL_STRING(&second, "b");

    zend::array_add_or_merge(arr.ptr(), ZEND_STRL("k"), &first);
    zend::array_add_or_merge(arr.ptr(), ZEND_STRL("k"), &second);

    zval *got = zend::array_get(arr.ptr(), ZEND_STRL("k"));
    ASSERT_NE(got, nullptr);
    ASSERT_TRUE(ZVAL_IS_ARRAY(got));
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(got)), 2u);

    zval *v0 = zend::array_get(got, zero);
    zval *v1 = zend::array_get(got, 1);
    ASSERT_NE(v0, nullptr);
    ASSERT_NE(v1, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(v0), "a");
    EXPECT_STREQ(Z_STRVAL_P(v1), "b");
}

TEST(ZendArray, ArrayAddOrMergeZendStringKey) {
    ArrGuard arr;
    ZstrGuard key("k");
    zval first;
    zval second;
    ZVAL_STRING(&first, "a");
    ZVAL_STRING(&second, "b");

    zend::array_add_or_merge(arr.ptr(), key.get(), &first);
    zend::array_add_or_merge(arr.ptr(), key.get(), &second);

    zval *got = zend::array_get(arr.ptr(), ZEND_STRL("k"));
    ASSERT_NE(got, nullptr);
    ASSERT_TRUE(ZVAL_IS_ARRAY(got));
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(got)), 2u);
}

// ---------------------------------------------------------------------------
// array_add_or_merge_borrow : explicit BORROW, +1.
// ---------------------------------------------------------------------------
TEST(ZendArray, ArrayAddOrMergeBorrow) {
    ArrGuard arr;
    ZvalGuard src;
    make_string(src.ptr(), "borrow");

    zend::array_add_or_merge_borrow(arr.ptr(), ZEND_STRL("k"), src.ptr());
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 2);

    arr.release();
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
    EXPECT_STREQ(Z_STRVAL_P(src.ptr()), "borrow");
}

TEST(ZendArray, ArrayAddOrMergeBorrowZendStringKey) {
    ArrGuard arr;
    ZstrGuard key("k");
    ZvalGuard src;
    make_string(src.ptr(), "borrow");

    zend::array_add_or_merge_borrow(arr.ptr(), key.get(), src.ptr());
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 2);

    arr.release();
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
}

// ---------------------------------------------------------------------------
// object_set : BORROW, but Zend does the addref internally -- the exact
// opposite of array_set. No reference may be added by the wrapper.
// ---------------------------------------------------------------------------
TEST(ZendArray, ObjectSetZvalBorrow) {
    ZvalGuard obj;
    make_object(obj.ptr());
    ZvalGuard src;
    make_string(src.ptr(), "prop");

    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
    zend::object_set(obj.ptr(), ZEND_STRL("p"), src.ptr());
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 2);

    zval *got = zend_hash_str_find(Z_OBJPROP_P(obj.ptr()), ZEND_STRL("p"));
    ASSERT_NE(got, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(got), "prop");

    obj.release();
    EXPECT_ZVAL_REFCOUNT(src.ptr(), 1);
    EXPECT_STREQ(Z_STRVAL_P(src.ptr()), "prop");
}

TEST(ZendArray, ObjectSetZendStringBorrow) {
    ZvalGuard obj;
    make_object(obj.ptr());
    ZstrGuard name("p");
    ZstrGuard value("prop");

    EXPECT_ZSTR_REFCOUNT(value.get(), 1);
    zend::object_set(Z_OBJ_P(obj.ptr()), name.get(), value.get());
    EXPECT_ZSTR_REFCOUNT(value.get(), 2);

    zval *got = zend_hash_str_find(Z_OBJPROP_P(obj.ptr()), ZEND_STRL("p"));
    ASSERT_NE(got, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(got), "prop");

    obj.release();
    EXPECT_ZSTR_REFCOUNT(value.get(), 1);
}

TEST(ZendArray, ObjectSetCopyOverloads) {
    ZvalGuard obj;
    make_object(obj.ptr());

    zend::object_set(obj.ptr(), ZEND_STRL("s"), "text");
    zend::object_set(obj.ptr(), ZEND_STRL("l"), static_cast<zend_long>(7));

    zval *s = zend_hash_str_find(Z_OBJPROP_P(obj.ptr()), ZEND_STRL("s"));
    zval *l = zend_hash_str_find(Z_OBJPROP_P(obj.ptr()), ZEND_STRL("l"));
    ASSERT_NE(s, nullptr);
    ASSERT_NE(l, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(s), "text");
    EXPECT_EQ(Z_LVAL_P(l), 7);
}

// ---------------------------------------------------------------------------
// array_is_list / array_get / array_unset sanity
// ---------------------------------------------------------------------------
TEST(ZendArray, ArrayHelpers) {
    zend_long zero = 0;
    ArrGuard arr;
    zval nul;
    ZVAL_NULL(&nul);
    zend::array_add(arr.ptr(), &nul);
    EXPECT_TRUE(zend::array_is_list(arr.ptr()));

    zval *v = zend::array_get(arr.ptr(), zero);
    ASSERT_NE(v, nullptr);
    EXPECT_EQ(Z_TYPE_P(v), IS_NULL);

    zend::array_unset(arr.ptr(), ZEND_STRL("missing"));
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(arr.ptr())), 1u);
}

// The positive refcount assertions above are the guard against #6525: with a
// missing zend_string_copy(), ArraySetZendStringBorrow would observe refcount 1
// after array_set() and the array destructor would free the caller's string.
// A separate "missing copy" death test is intentionally omitted here because it
// only aborts under an ASan build; the plain build cannot reliably detect the
// resulting use-after-free and would give a false sense of safety.
