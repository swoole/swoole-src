#include "test_zend.h"

#include <string>

using namespace swoole::test;

// ---------------------------------------------------------------------------
// http2::HeaderSet -- header-only, allocates its own nghttp2_nv array.
// ---------------------------------------------------------------------------
TEST(HttpBase, HeaderSetAddLowercasesAndCopiesValue) {
    swoole::http2::HeaderSet headers(4);
    headers.add(0, ZEND_STRL("X-Foo"), ZEND_STRL("Bar"));
    headers.reserve_one();
    headers.add(1, ZEND_STRL("Content-Type"), ZEND_STRL("text/html"));
    headers.reserve_one();

    EXPECT_EQ(headers.len(), 2u);
    nghttp2_nv *nvs = headers.get();
    ASSERT_NE(nvs, nullptr);

    EXPECT_EQ(std::string(reinterpret_cast<char *>(nvs[0].name), nvs[0].namelen), "x-foo");
    EXPECT_EQ(std::string(reinterpret_cast<char *>(nvs[0].value), nvs[0].valuelen), "Bar");
    EXPECT_EQ(std::string(reinterpret_cast<char *>(nvs[1].name), nvs[1].namelen), "content-type");
    EXPECT_EQ(std::string(reinterpret_cast<char *>(nvs[1].value), nvs[1].valuelen), "text/html");

    // add() owns independent copies; it must not store the caller's pointers.
    EXPECT_NE(nvs[0].value, reinterpret_cast<const uint8_t *>("Bar"));
    EXPECT_NE(nvs[0].flags & NGHTTP2_NV_FLAG_NO_COPY_NAME, 0);
    EXPECT_NE(nvs[0].flags & NGHTTP2_NV_FLAG_NO_COPY_VALUE, 0);
}

// The overflow branch of HeaderSet::add() and the CRLF/NUL detection branch of
// swoole_http_has_crlf() call php_swoole_error()/php_swoole_fatal_error(), which
// read SWOOLE_G. That module global is only consistent after swoole's MINIT, so
// those error-reporting paths are covered by .phpt instead; here we exercise
// only the pure, warning-free code paths.
TEST(HttpBase, HasCrlfPassesClean) {
    EXPECT_FALSE(swoole_http_has_crlf("hello world", 11));
    EXPECT_FALSE(swoole_http_has_crlf("", 0));
    EXPECT_FALSE(swoole_http_has_crlf("a=b; c=d", 8));
}

// ---------------------------------------------------------------------------
// swoole_http_token_list_contains_value -- needs SwooleTG.buffer_stack,
// initialised by swoole_thread_init() in main.cpp.
// ---------------------------------------------------------------------------
TEST(HttpBase, TokenListContainsValue) {
    EXPECT_EQ(swoole_http_token_list_contains_value("gzip", 4, "gzip"), 1);
    EXPECT_EQ(swoole_http_token_list_contains_value("gzip, br", 8, "br"), 1);
    EXPECT_EQ(swoole_http_token_list_contains_value("br, gzip", 8, "gzip"), 1);
    EXPECT_EQ(swoole_http_token_list_contains_value("GZIP", 4, "gzip"), 1);
    EXPECT_EQ(swoole_http_token_list_contains_value("gzip", 4, "br"), 0);
    EXPECT_EQ(swoole_http_token_list_contains_value("", 0, "gzip"), 0);
}

TEST(HttpBase, TokenListRejectsOversizedInput) {
    std::string big(SW_STACK_BUFFER_SIZE, 'a');
    EXPECT_EQ(swoole_http_token_list_contains_value(big.c_str(), big.length(), "gzip"), -1);
}
