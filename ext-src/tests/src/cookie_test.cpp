#include "test_zend.h"

using namespace swoole::test;
using swoole::http::Cookie;

TEST(Cookie, StringSetterCanReuseItsOnlyOwnedReference) {
    ArrGuard fields;
    zend_string *name = zend_string_init("reused-name", 11, false);
    {
        Cookie cookie;
        cookie.withName(name);
        zend_string_release(name);
        EXPECT_ZSTR_REFCOUNT(name, 1);
        EXPECT_EQ(cookie.withName(name), &cookie);
        EXPECT_ZSTR_REFCOUNT(name, 1);
        cookie.toArray(fields.ptr());
        EXPECT_EQ(Z_STR_P(zend::array_get(fields.ptr(), ZEND_STRL("name"))), name);
    }
    EXPECT_ZSTR_REFCOUNT(name, 1);
    EXPECT_STREQ(ZSTR_VAL(name), "reused-name");
}

// ---------------------------------------------------------------------------
// #6525 regression: toArray() must copy the cookie's own zend_strings instead
// of handing them to the array. add_assoc_str_ex() adopts its argument, so a
// missing zend_string_copy() would leave the Cookie with dangling strings once
// the returned array is destroyed (toString() reads freed memory, reset()
// double-frees).
// ---------------------------------------------------------------------------
TEST(Cookie, ToArrayKeepsFieldStringsAlive) {
    ZstrGuard name("name_x");
    ZstrGuard value("value_x");
    ZstrGuard path("/p_x");
    ZstrGuard domain("d_x.example.com");
    ZstrGuard same_site("Lax");
    ZstrGuard priority("High");
    ArrGuard arr;

    {
        Cookie cookie;
        cookie.withName(name.get())
            ->withValue(value.get())
            ->withPath(path.get())
            ->withDomain(domain.get())
            ->withSameSite(same_site.get())
            ->withPriority(priority.get());

        // withXxx() borrows: it adds one reference per configured field.
        EXPECT_ZSTR_REFCOUNT(name.get(), 2);

        cookie.toArray(arr.ptr());

        // toArray() copies each string: one more reference per field.
        EXPECT_ZSTR_REFCOUNT(name.get(), 3);

        EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(arr.ptr())), 11u);

        const char *keys[] = {"name", "value", "path", "domain", "sameSite", "priority"};
        zend_string *expected[] = {name.get(), value.get(), path.get(), domain.get(), same_site.get(), priority.get()};
        for (int i = 0; i < 6; i++) {
            zval *got = zend::array_get(arr.ptr(), keys[i], strlen(keys[i]));
            ASSERT_NE(got, nullptr) << keys[i];
            ASSERT_TRUE(ZVAL_IS_STRING(got)) << keys[i];
            EXPECT_EQ(Z_STR_P(got), expected[i]) << keys[i];
        }

        zval *encode = zend::array_get(arr.ptr(), ZEND_STRL("encode"));
        zval *expires = zend::array_get(arr.ptr(), ZEND_STRL("expires"));
        zval *secure = zend::array_get(arr.ptr(), ZEND_STRL("secure"));
        zval *http_only = zend::array_get(arr.ptr(), ZEND_STRL("httpOnly"));
        zval *partitioned = zend::array_get(arr.ptr(), ZEND_STRL("partitioned"));
        ASSERT_NE(encode, nullptr);
        ASSERT_NE(expires, nullptr);
        ASSERT_NE(secure, nullptr);
        ASSERT_NE(http_only, nullptr);
        ASSERT_NE(partitioned, nullptr);
        EXPECT_EQ(Z_TYPE_P(encode), IS_TRUE);
        EXPECT_EQ(Z_LVAL_P(expires), 0);
        EXPECT_EQ(Z_TYPE_P(secure), IS_FALSE);
        EXPECT_EQ(Z_TYPE_P(http_only), IS_FALSE);
        EXPECT_EQ(Z_TYPE_P(partitioned), IS_FALSE);
    }

    // Cookie destroyed, but the array still holds its copies.
    EXPECT_ZSTR_REFCOUNT(name.get(), 2);
    arr.release();
    EXPECT_ZSTR_REFCOUNT(name.get(), 1);
    EXPECT_STREQ(ZSTR_VAL(name.get()), "name_x");
    EXPECT_STREQ(ZSTR_VAL(value.get()), "value_x");
}

TEST(Cookie, ToArrayEmptyFieldsAreEmptyStrings) {
    Cookie cookie;
    ArrGuard arr;
    cookie.toArray(arr.ptr());

    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(arr.ptr())), 11u);
    const char *keys[] = {"name", "value", "path", "domain", "sameSite", "priority"};
    for (const char *key : keys) {
        zval *got = zend::array_get(arr.ptr(), key, strlen(key));
        ASSERT_NE(got, nullptr) << key;
        ASSERT_TRUE(ZVAL_IS_STRING(got)) << key;
        EXPECT_EQ(Z_STRLEN_P(got), 0u) << key;
    }
}

TEST(Cookie, ToStringBasic) {
    Cookie cookie;
    ZstrGuard name("sid");
    ZstrGuard value("abc");
    cookie.withName(name.get())->withValue(value.get());

    zend_string *out = cookie.toString();
    ASSERT_NE(out, nullptr);
    EXPECT_TRUE(strstr(ZSTR_VAL(out), "sid=abc") != nullptr);
    zend_string_release(out);
}

// Only the successful serialization paths are exercised here. The validation
// failures call php_swoole_error(), which reads SWOOLE_G and therefore needs
// the extension MINIT; those error-reporting paths belong to the .phpt suite.
TEST(Cookie, ToStringEmptyValueIsDeleted) {
    Cookie cookie;
    ZstrGuard name("sid");
    cookie.withName(name.get());  // no value configured

    zend_string *out = cookie.toString();
    ASSERT_NE(out, nullptr);
    EXPECT_TRUE(strstr(ZSTR_VAL(out), "sid=deleted") != nullptr);
    EXPECT_TRUE(strstr(ZSTR_VAL(out), "Max-Age=0") != nullptr);
    zend_string_release(out);
}

TEST(Cookie, ResetClearsConfiguredFields) {
    ZstrGuard name("sid");
    ZstrGuard value("abc");
    ArrGuard arr;
    {
        Cookie cookie;
        cookie.withName(name.get())
            ->withValue(value.get())
            ->withExpires(123)
            ->withSecure(true)
            ->withHttpOnly(true)
            ->withPartitioned(true);
        EXPECT_ZSTR_REFCOUNT(name.get(), 2);  // guard + cookie
        cookie.reset();
        EXPECT_ZSTR_REFCOUNT(name.get(), 1);  // only the guard remains

        cookie.toArray(arr.ptr());
        zval *got = zend::array_get(arr.ptr(), ZEND_STRL("name"));
        ASSERT_NE(got, nullptr);
        EXPECT_EQ(Z_STRLEN_P(got), 0u);
        EXPECT_EQ(Z_LVAL_P(zend::array_get(arr.ptr(), ZEND_STRL("expires"))), 0);
        EXPECT_EQ(Z_TYPE_P(zend::array_get(arr.ptr(), ZEND_STRL("encode"))), IS_TRUE);
        for (const char *key : {"secure", "httpOnly", "partitioned"}) {
            EXPECT_EQ(Z_TYPE_P(zend::array_get(arr.ptr(), key, strlen(key))), IS_FALSE);
        }
    }
    // toArray() created fresh empty strings; none of them references name.get().
    EXPECT_ZSTR_REFCOUNT(name.get(), 1);
}
