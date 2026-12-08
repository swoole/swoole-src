#include "test_zend.h"

#include <cstring>
#include <string>

using namespace swoole::test;

// ---------------------------------------------------------------------------
// swoole_http_parse_cookie
// ---------------------------------------------------------------------------
TEST(HttpParse, ParseCookieBasic) {
    ArrGuard cookies;
    swoole_http_parse_cookie(cookies.ptr(), ZEND_STRL("a=1; b=hello; c=3"));

    zval *a = zend::array_get(cookies.ptr(), ZEND_STRL("a"));
    zval *b = zend::array_get(cookies.ptr(), ZEND_STRL("b"));
    zval *c = zend::array_get(cookies.ptr(), ZEND_STRL("c"));
    ASSERT_NE(a, nullptr);
    ASSERT_NE(b, nullptr);
    ASSERT_NE(c, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(a), "1");
    EXPECT_STREQ(Z_STRVAL_P(b), "hello");
    EXPECT_STREQ(Z_STRVAL_P(c), "3");
}

TEST(HttpParse, ParseCookieEmptyAndSingle) {
    ArrGuard cookies;
    swoole_http_parse_cookie(cookies.ptr(), "", 0);
    EXPECT_EQ(php_swoole_array_length_safe(cookies.ptr()), 0);

    ArrGuard one;
    swoole_http_parse_cookie(one.ptr(), ZEND_STRL("sid=abc123"));
    zval *sid = zend::array_get(one.ptr(), ZEND_STRL("sid"));
    ASSERT_NE(sid, nullptr);
    EXPECT_STREQ(Z_STRVAL_P(sid), "abc123");
}

TEST(HttpParse, ParseCookieWithEmptyValue) {
    ArrGuard cookies;
    swoole_http_parse_cookie(cookies.ptr(), ZEND_STRL("empty=; flag"));
    EXPECT_GE(php_swoole_array_length_safe(cookies.ptr()), 1);
}

// ---------------------------------------------------------------------------
// swoole_http_token_list_contains_value
// Return: 1 found, 0 absent, -1 input too large for the scratch buffer.
// ---------------------------------------------------------------------------
TEST(HttpParse, TokenListCommaSeparated) {
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("gzip, deflate, br"), "br"), 1);
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("gzip, deflate, br"), "gzip"), 1);
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("gzip, deflate, br"), "deflate"), 1);
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("gzip, deflate, br"), "zstd"), 0);
}

TEST(HttpParse, TokenListCaseInsensitive) {
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("GZIP"), "gzip"), 1);
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("Br, Gzip"), "gzip"), 1);
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("gzip"), "GZIP"), 1);
}

TEST(HttpParse, TokenListSurroundingWhitespace) {
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("  gzip  ,  br  "), "br"), 1);
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("gzip,\tbr"), "br"), 1);
}

TEST(HttpParse, TokenListNoPartialMatch) {
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("gzipfoo"), "gzip"), 0);
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("xgzip"), "gzip"), 0);
}

TEST(HttpParse, TokenListEmptyAndZeroLength) {
    EXPECT_EQ(swoole_http_token_list_contains_value("", 0, "gzip"), 0);
    EXPECT_EQ(swoole_http_token_list_contains_value(ZEND_STRL("gzip"), ""), 0);
}

TEST(HttpParse, TokenListOversizedInput) {
    std::string big(SW_STACK_BUFFER_SIZE, 'a');
    EXPECT_EQ(swoole_http_token_list_contains_value(big.c_str(), big.length(), "gzip"), -1);
}
