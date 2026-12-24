#include "test_zend.h"

#include <cstring>
#include <ctime>

using zend::known_strings;
using namespace swoole::test;
using swoole::http::Context;
using swoole::http::Cookie;

// Arithmetic and memory helpers from php_swoole_http.h. Anything that needs a live connection, a running
// Server or an HTTP/2 session (send, send_file, streams, flow control, ...) stays in the phpt suite.

namespace {

// A bare Context is zero-initialized like swoole_http_context_new() does, minus the PHP objects that need MINIT.
struct ContextGuard {
    Context *ctx;

    ContextGuard() {
        ctx = new Context();
        ZVAL_NULL(&ctx->zsocket);
    }

    ~ContextGuard() {
        ctx->free();
    }
};

zval cookie_array(const Cookie &cookie) {
    zval arr;
    cookie.toArray(&arr);
    return arr;
}

}  // namespace

TEST(HttpRequestHeaders, CommonFieldsRemainScalars) {
    ZvalGuard headers;
    array_init(headers.ptr());
    for (const char *name : {"Host",
                             "User-Agent",
                             "Accept",
                             "Content-Type",
                             "Content-Length",
                             "Authorization",
                             "Connection",
                             "Accept-Encoding"}) {
        swoole_http_request_add_header(headers.ptr(), name, strlen(name), ZEND_STRL("first"));
        swoole_http_request_add_header(headers.ptr(), name, strlen(name), ZEND_STRL("last"));
    }
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(headers.ptr())), 8u);
    for (const char *name : {"host",
                             "user-agent",
                             "accept",
                             "content-type",
                             "content-length",
                             "authorization",
                             "connection",
                             "accept-encoding"}) {
        zval *value = zend_hash_str_find(Z_ARRVAL_P(headers.ptr()), name, strlen(name));
        ASSERT_NE(value, nullptr);
        ASSERT_EQ(Z_TYPE_P(value), IS_STRING);
        EXPECT_STREQ(Z_STRVAL_P(value), "last");
    }
}

TEST(HttpRequestHeaders, MergedFieldsPreserveCaseInsensitiveOrderAndEmptyValues) {
    ZvalGuard headers;
    array_init(headers.ptr());
    for (const char *name : {"X-Metadata", "Traceparent", "Cookie", "Upgrade"}) {
        swoole_http_request_add_header(headers.ptr(), name, strlen(name), "", 0);
    }
    for (const char *name : {"x-metadata", "traceparent", "cookie", "upgrade"}) {
        swoole_http_request_add_header(headers.ptr(), name, strlen(name), ZEND_STRL("second"));
        swoole_http_request_add_header(headers.ptr(), name, strlen(name), ZEND_STRL("third"));
        zval *value = zend_hash_str_find(Z_ARRVAL_P(headers.ptr()), name, strlen(name));
        ASSERT_NE(value, nullptr);
        ASSERT_EQ(Z_TYPE_P(value), IS_ARRAY);
        EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(value)), 3u);
        EXPECT_STREQ(Z_STRVAL_P(zend_hash_index_find(Z_ARRVAL_P(value), 0)), "");
        EXPECT_STREQ(Z_STRVAL_P(zend_hash_index_find(Z_ARRVAL_P(value), 1)), "second");
        EXPECT_STREQ(Z_STRVAL_P(zend_hash_index_find(Z_ARRVAL_P(value), 2)), "third");
    }
}

// ---------------------------------------------------------------------------
// Cookie scalar setters and field ownership
// ---------------------------------------------------------------------------
TEST(HttpCookieFields, ScalarSettersAreChainableAndVisibleInArray) {
    Cookie cookie;
    EXPECT_EQ(cookie.withExpires(1700000000), &cookie);
    EXPECT_EQ(cookie.withSecure(true), &cookie);
    EXPECT_EQ(cookie.withHttpOnly(true), &cookie);
    EXPECT_EQ(cookie.withPartitioned(true), &cookie);

    zval arr = cookie_array(cookie);
    HashTable *ht = Z_ARRVAL(arr);
    EXPECT_EQ(Z_LVAL_P(zend_hash_str_find(ht, ZEND_STRL("expires"))), 1700000000);
    EXPECT_EQ(Z_TYPE_P(zend_hash_str_find(ht, ZEND_STRL("secure"))), IS_TRUE);
    EXPECT_EQ(Z_TYPE_P(zend_hash_str_find(ht, ZEND_STRL("httpOnly"))), IS_TRUE);
    EXPECT_EQ(Z_TYPE_P(zend_hash_str_find(ht, ZEND_STRL("partitioned"))), IS_TRUE);
    zval_ptr_dtor(&arr);

    cookie.withSecure(false)->withHttpOnly(false)->withPartitioned(false)->withExpires(0);
    arr = cookie_array(cookie);
    EXPECT_EQ(Z_TYPE_P(zend_hash_str_find(Z_ARRVAL(arr), ZEND_STRL("secure"))), IS_FALSE);
    EXPECT_EQ(Z_LVAL_P(zend_hash_str_find(Z_ARRVAL(arr), ZEND_STRL("expires"))), 0);
    zval_ptr_dtor(&arr);
}

TEST(HttpCookieFields, StringSetterReplacesAndReleasesPreviousValue) {
    ZstrGuard first("first");
    ZstrGuard second("second");
    Cookie cookie;

    cookie.withName(first.get());
    EXPECT_ZSTR_REFCOUNT(first.get(), 2);
    cookie.withName(second.get());
    EXPECT_ZSTR_REFCOUNT(first.get(), 1);  // the previous value was released
    EXPECT_ZSTR_REFCOUNT(second.get(), 2);
}

TEST(HttpCookieFields, EmptyOrNullStringClearsTheField) {
    ZstrGuard value("v");
    ZstrGuard empty("");
    Cookie cookie;

    cookie.withValue(value.get());
    EXPECT_ZSTR_REFCOUNT(value.get(), 2);
    cookie.withValue(empty.get());  // an empty string means "unset", not "empty value"
    EXPECT_ZSTR_REFCOUNT(value.get(), 1);
    EXPECT_ZSTR_REFCOUNT(empty.get(), 1);

    cookie.withValue(value.get());
    cookie.withValue(nullptr);
    EXPECT_ZSTR_REFCOUNT(value.get(), 1);

    zval arr = cookie_array(cookie);
    // toArray() reports unset string fields as empty strings.
    zval *zv = zend_hash_str_find(Z_ARRVAL(arr), ZEND_STRL("value"));
    ASSERT_EQ(Z_TYPE_P(zv), IS_STRING);
    EXPECT_EQ(Z_STRLEN_P(zv), 0u);
    zval_ptr_dtor(&arr);
}

// ---------------------------------------------------------------------------
// allocator callbacks handed to zlib / brotli / nghttp2
// ---------------------------------------------------------------------------
TEST(HttpMemory, ZlibAllocFreeRoundTrip) {
    voidpf p = php_zlib_alloc(nullptr, 16, 8);
    ASSERT_NE(p, nullptr);
    memset(p, 0xAB, 128);  // the whole items * size region is writable
    php_zlib_free(nullptr, p);
}

TEST(HttpMemory, BrotliAllocFreeRoundTrip) {
    void *p = php_brotli_alloc(nullptr, 256);
    ASSERT_NE(p, nullptr);
    memset(p, 0xCD, 256);
    php_brotli_free(nullptr, p);
}

TEST(HttpMemory, Nghttp2MemUsesTheRequestAllocator) {
    nghttp2_mem *mem = php_nghttp2_mem();
    ASSERT_NE(mem, nullptr);
    EXPECT_EQ(mem, php_nghttp2_mem());  // one shared table

    void *p = mem->malloc(32, mem->mem_user_data);
    ASSERT_NE(p, nullptr);
    memset(p, 1, 32);
    p = mem->realloc(p, 64, mem->mem_user_data);
    ASSERT_NE(p, nullptr);
    EXPECT_EQ(static_cast<unsigned char *>(p)[31], 1);  // realloc keeps the old contents
    mem->free(p, mem->mem_user_data);

    auto *z = static_cast<unsigned char *>(mem->calloc(4, 8, mem->mem_user_data));
    ASSERT_NE(z, nullptr);
    for (int i = 0; i < 32; i++) {
        EXPECT_EQ(z[i], 0);
    }
    mem->free(z, mem->mem_user_data);
}

// ---------------------------------------------------------------------------
// Date header cache
// ---------------------------------------------------------------------------
TEST(HttpDate, FormatIsRfc7231) {
    zend_string *date = php_swoole_http_get_date();
    ASSERT_NE(date, nullptr);
    // e.g. "Tue, 08 Dec 2026 07:12:16 GMT"
    ASSERT_EQ(ZSTR_LEN(date), 29u);
    EXPECT_EQ(ZSTR_VAL(date)[3], ',');
    EXPECT_STREQ(ZSTR_VAL(date) + 26, "GMT");
    EXPECT_EQ(ZSTR_VAL(date)[19], ':');
}

TEST(HttpDate, CachedWithinTheSameSecond) {
    // The cache is keyed by the wall-clock second; retry once when the second rolls over between calls.
    for (int attempt = 0; attempt < 3; attempt++) {
        const time_t before = time(nullptr);
        zend_string *a = php_swoole_http_get_date();
        zend_string *b = php_swoole_http_get_date();
        if (time(nullptr) == before) {
            EXPECT_EQ(a, b);
            return;
        }
    }
    GTEST_SKIP() << "the clock kept ticking over a second boundary";
}

// ---------------------------------------------------------------------------
// Vary header
// ---------------------------------------------------------------------------
TEST(HttpVary, DetectsAcceptEncodingAndWildcard) {
    auto has = [](const char *s) { return swoole_http_response_vary_contains_encoding(s, strlen(s)); };
    EXPECT_TRUE(has("Accept-Encoding"));
    EXPECT_TRUE(has("accept-encoding"));
    EXPECT_TRUE(has("Origin, Accept-Encoding"));
    EXPECT_TRUE(has("Origin,\tAccept-Encoding , Cookie"));
    EXPECT_TRUE(has("*"));
    EXPECT_TRUE(has("Origin, *"));
}

TEST(HttpVary, RejectsOtherTokensAndPartialMatches) {
    auto has = [](const char *s) { return swoole_http_response_vary_contains_encoding(s, strlen(s)); };
    EXPECT_FALSE(has(""));
    EXPECT_FALSE(has("Origin"));
    EXPECT_FALSE(has("Origin, Cookie"));
    EXPECT_FALSE(has("Accept-Encoding-X"));
    EXPECT_FALSE(has("X-Accept-Encoding"));
    EXPECT_FALSE(has(",,,"));
    // The length bounds the scan; bytes after it are ignored.
    EXPECT_FALSE(swoole_http_response_vary_contains_encoding("Origin, Accept-Encoding", 6));
}

// ---------------------------------------------------------------------------
// Context: preformatted response header keys
// ---------------------------------------------------------------------------
TEST(HttpContextHeaders, KnownKeysPreserveCaseAndValueOwnership) {
    ContextGuard g;
    ZvalGuard response;
    make_object(response.ptr());
    ZVAL_COPY_VALUE(&g.ctx->response.zobject, response.ptr());
    ON_SCOPE_EXIT {
        ZVAL_UNDEF(&g.ctx->response.zobject);
    };

    ZvalGuard value;
    make_string(value.ptr(), "original");
    zend_string *key = known_strings.ContentTypeCapitalized;
    ASSERT_TRUE(g.ctx->set_header(key, value.ptr()));
    EXPECT_ZVAL_REFCOUNT(value.ptr(), 2);

    zval *headers = zend::object_array(response.ptr(), known_strings.Header);
    EXPECT_EQ(zend_hash_find(Z_ARRVAL_P(headers), known_strings.ContentType), nullptr);
    ASSERT_TRUE(g.ctx->set_header(key, "a\0b", 3));
    EXPECT_ZVAL_REFCOUNT(value.ptr(), 1);
    zval *stored = zend_hash_find(Z_ARRVAL_P(headers), key);
    ASSERT_NE(stored, nullptr);
    ASSERT_EQ(Z_TYPE_P(stored), IS_STRING);
    EXPECT_EQ(Z_STRLEN_P(stored), 3u);
    EXPECT_EQ(memcmp(Z_STRVAL_P(stored), "a\0b", 3), 0);

    ASSERT_TRUE(g.ctx->set_header(key, std::string("text/plain")));
    EXPECT_STREQ(Z_STRVAL_P(zend_hash_find(Z_ARRVAL_P(headers), key)), "text/plain");
    EXPECT_EQ(zend_hash_num_elements(Z_ARRVAL_P(headers)), 1u);
}

// ---------------------------------------------------------------------------
// Context: compression negotiation
// ---------------------------------------------------------------------------
namespace {
int negotiate(ContextGuard &g, const char *accept) {
    g.ctx->set_compression_method(accept, strlen(accept));
    return g.ctx->compression_method;
}
}  // namespace

TEST(HttpContextCompression, SupportedPreferenceMatchesBuild) {
    EXPECT_TRUE(php_swoole_http_compression_method_is_supported(HTTP_COMPRESS_NONE));
    EXPECT_FALSE(php_swoole_http_compression_method_is_supported(-1));
    EXPECT_FALSE(php_swoole_http_compression_method_is_supported(ZEND_LONG_MAX));
#ifdef SW_HAVE_ZLIB
    EXPECT_TRUE(php_swoole_http_compression_method_is_supported(HTTP_COMPRESS_GZIP));
    EXPECT_TRUE(php_swoole_http_compression_method_is_supported(HTTP_COMPRESS_DEFLATE));
#else
    EXPECT_FALSE(php_swoole_http_compression_method_is_supported(HTTP_COMPRESS_GZIP));
    EXPECT_FALSE(php_swoole_http_compression_method_is_supported(HTTP_COMPRESS_DEFLATE));
#endif
#ifdef SW_HAVE_BROTLI
    EXPECT_TRUE(php_swoole_http_compression_method_is_supported(HTTP_COMPRESS_BR));
#else
    EXPECT_FALSE(php_swoole_http_compression_method_is_supported(HTTP_COMPRESS_BR));
#endif
#ifdef SW_HAVE_ZSTD
    EXPECT_TRUE(php_swoole_http_compression_method_is_supported(HTTP_COMPRESS_ZSTD));
#else
    EXPECT_FALSE(php_swoole_http_compression_method_is_supported(HTTP_COMPRESS_ZSTD));
#endif
}

TEST(HttpContextCompression, RepeatedFieldsRetainEarlierWeightsAndExclusions) {
    ContextGuard g;
    g.ctx->compression_preferred = HTTP_COMPRESS_DEFLATE;
    EXPECT_EQ(negotiate(g, "gzip"), HTTP_COMPRESS_GZIP);
    g.ctx->set_compression_method(ZEND_STRL("deflate;q=0.1"), true);
    EXPECT_EQ(g.ctx->compression_method, HTTP_COMPRESS_GZIP);
    EXPECT_EQ(negotiate(g, "deflate;q=0"), HTTP_COMPRESS_NONE);
    g.ctx->set_compression_method(ZEND_STRL("gzip, *;q=0.2"), true);
    EXPECT_EQ(g.ctx->compression_method, HTTP_COMPRESS_GZIP);
    EXPECT_EQ(negotiate(g, "identity"), HTTP_COMPRESS_NONE);
    g.ctx->set_compression_method(ZEND_STRL("deflate"), true);
    EXPECT_EQ(g.ctx->compression_method, HTTP_COMPRESS_NONE);
    EXPECT_EQ(negotiate(g, "gzip, deflate"), HTTP_COMPRESS_DEFLATE);
}

TEST(HttpContextCompression, ConfiguredLevelIsNotNarrowed) {
    EXPECT_EQ(php_swoole_http_normalize_compression_level(ZEND_LONG_MIN), 0);
    EXPECT_EQ(php_swoole_http_normalize_compression_level(0), 0);
    EXPECT_EQ(php_swoole_http_normalize_compression_level(256), 256);
    EXPECT_EQ(php_swoole_http_normalize_compression_level(ZEND_LONG_MAX), INT_MAX);
}

TEST(HttpContextCompression, PicksSupportedCoding) {
    ContextGuard g;
    EXPECT_EQ(negotiate(g, "gzip"), HTTP_COMPRESS_GZIP);
    EXPECT_TRUE(g.ctx->accept_compression);
    EXPECT_STREQ(g.ctx->get_content_encoding(), "gzip");

    EXPECT_EQ(negotiate(g, "deflate"), HTTP_COMPRESS_DEFLATE);
    EXPECT_STREQ(g.ctx->get_content_encoding(), "deflate");

    EXPECT_EQ(negotiate(g, "  GZIP  "), HTTP_COMPRESS_GZIP);  // case and whitespace insensitive
}

TEST(HttpContextCompression, HonoursQualityValues) {
    ContextGuard g;
    EXPECT_EQ(negotiate(g, "gzip;q=0.5, deflate;q=0.9"), HTTP_COMPRESS_DEFLATE);
    EXPECT_EQ(negotiate(g, "gzip;q=0, deflate"), HTTP_COMPRESS_DEFLATE);
    // q=0 forbids the coding even when it is the only one offered.
    EXPECT_EQ(negotiate(g, "gzip;q=0"), HTTP_COMPRESS_NONE);
    EXPECT_FALSE(g.ctx->accept_compression);
    EXPECT_EQ(g.ctx->get_content_encoding(), nullptr);
}

TEST(HttpContextCompression, WildcardIdentityAndGarbage) {
    ContextGuard g;
    EXPECT_NE(negotiate(g, "*"), HTTP_COMPRESS_NONE);
    // An explicit exclusion beats the wildcard.
    EXPECT_EQ(negotiate(g, "*;q=0.1, gzip;q=0, deflate;q=0, br;q=0, zstd;q=0"), HTTP_COMPRESS_NONE);
    EXPECT_EQ(negotiate(g, "identity"), HTTP_COMPRESS_NONE);
    EXPECT_EQ(negotiate(g, "identity;q=1, gzip;q=0.5"), HTTP_COMPRESS_NONE);
    EXPECT_EQ(negotiate(g, ""), HTTP_COMPRESS_NONE);
    EXPECT_EQ(negotiate(g, "unknown-coding"), HTTP_COMPRESS_NONE);
    EXPECT_EQ(negotiate(g, "gzip;q=banana"), HTTP_COMPRESS_NONE);
    EXPECT_EQ(negotiate(g, "gzip;q=1.5"), HTTP_COMPRESS_NONE);
}

TEST(HttpContextCompression, ResultIsRecomputedEachTime) {
    ContextGuard g;
    EXPECT_EQ(negotiate(g, "gzip"), HTTP_COMPRESS_GZIP);
    EXPECT_EQ(negotiate(g, "unknown"), HTTP_COMPRESS_NONE);
    EXPECT_FALSE(g.ctx->accept_compression);
}

#ifdef SW_HAVE_ZLIB
TEST(HttpContextCompression, ZlibEffectiveLevelDoesNotChangeConfiguredLevel) {
    const std::string body(1024, 'x');
    for (const char *encoding : {"gzip", "deflate"}) {
        for (int level : {0, 1, 6, 9, 12, 127, 128, 256, INT_MAX}) {
            SCOPED_TRACE(encoding);
            SCOPED_TRACE(level);
            ContextGuard g;
            g.ctx->compression_level = level;
            ASSERT_NE(negotiate(g, encoding), HTTP_COMPRESS_NONE);
            const int expected =
                level == 0 ? Z_BEST_SPEED : (level > Z_BEST_COMPRESSION ? Z_DEFAULT_COMPRESSION : level);
            EXPECT_EQ(g.ctx->get_compression_level(), expected);
            EXPECT_EQ(g.ctx->compression_level, level);
            ASSERT_TRUE(g.ctx->compress(body.data(), body.size()));
            EXPECT_EQ(g.ctx->compression_level, level);
        }
    }
}
#endif

#ifdef SW_HAVE_BROTLI
TEST(HttpContextCompression, BrotliEffectiveLevelDoesNotChangeConfiguredLevel) {
    const std::string body(1024, 'x');
    for (int level : {0, 1, 11, 12, 127, 128, 256, INT_MAX}) {
        SCOPED_TRACE(level);
        ContextGuard g;
        g.ctx->compression_level = level;
        ASSERT_EQ(negotiate(g, "br"), HTTP_COMPRESS_BR);
        const int expected = level > BROTLI_MAX_QUALITY ? BROTLI_DEFAULT_QUALITY : level;
        EXPECT_EQ(g.ctx->get_compression_level(), expected);
        EXPECT_EQ(g.ctx->compression_level, level);
        ASSERT_TRUE(g.ctx->compress(body.data(), body.size()));
        EXPECT_EQ(g.ctx->compression_level, level);
    }
}
#endif

#ifdef SW_HAVE_ZSTD
TEST(HttpContextCompression, ZstdEffectiveLevelDoesNotChangeConfiguredLevel) {
    const std::string body(1024, 'x');
    for (int level : {0, 1, 12, 127, 128, 256, INT_MAX}) {
        SCOPED_TRACE(level);
        ContextGuard g;
        g.ctx->compression_level = level;
        ASSERT_EQ(negotiate(g, "zstd"), HTTP_COMPRESS_ZSTD);
        const int expected = level == 0 || level > ZSTD_maxCLevel() ? ZSTD_CLEVEL_DEFAULT : level;
        EXPECT_EQ(g.ctx->get_compression_level(), expected);
        EXPECT_EQ(g.ctx->compression_level, level);
        ASSERT_TRUE(g.ctx->compress(body.data(), body.size()));
        EXPECT_EQ(g.ctx->compression_level, level);
    }
}
#endif

#if defined(SW_HAVE_ZLIB) && defined(SW_HAVE_ZSTD)
TEST(HttpContextCompression, RepeatedNegotiationPreservesZstdLevelAfterGzip) {
    const std::string body(1024, 'x');
    for (bool compress_first : {false, true}) {
        SCOPED_TRACE(compress_first);
        ContextGuard g;
        g.ctx->compression_level = 12;
        ASSERT_EQ(negotiate(g, "gzip;q=0.5"), HTTP_COMPRESS_GZIP);
        EXPECT_EQ(g.ctx->get_compression_level(), Z_DEFAULT_COMPRESSION);
        if (compress_first) {
            ASSERT_TRUE(g.ctx->compress(body.data(), body.size()));
        }
        EXPECT_EQ(g.ctx->compression_level, 12);
        ASSERT_EQ(negotiate(g, "zstd;q=1"), HTTP_COMPRESS_ZSTD);
        EXPECT_EQ(g.ctx->get_compression_level(), 12);
        ASSERT_TRUE(g.ctx->compress(body.data(), body.size()));
        EXPECT_EQ(g.ctx->compression_level, 12);

        std::string expected(ZSTD_compressBound(body.size()), '\0');
        const size_t length = ZSTD_compress(&expected[0], expected.size(), body.data(), body.size(), 12);
        ASSERT_FALSE(ZSTD_isError(length));
        ASSERT_EQ(g.ctx->zlib_buffer->length, length);
        EXPECT_EQ(memcmp(g.ctx->zlib_buffer->str, expected.data(), length), 0);
    }
}
#endif

#if defined(SW_HAVE_ZLIB) && defined(SW_HAVE_BROTLI)
TEST(HttpContextCompression, RepeatedNegotiationPreservesBrotliLevelAfterGzip) {
    const std::string body(1024, 'x');
    for (int level : {0, 10, 12, 127, 128, 256, INT_MAX}) {
        for (bool compress_first : {false, true}) {
            SCOPED_TRACE(level);
            SCOPED_TRACE(compress_first);
            ContextGuard g;
            g.ctx->compression_level = level;
            ASSERT_EQ(negotiate(g, "gzip;q=0.5"), HTTP_COMPRESS_GZIP);
            EXPECT_EQ(g.ctx->get_compression_level(), level == 0 ? Z_BEST_SPEED : Z_DEFAULT_COMPRESSION);
            if (compress_first) {
                ASSERT_TRUE(g.ctx->compress(body.data(), body.size()));
            }
            EXPECT_EQ(g.ctx->compression_level, level);
            ASSERT_EQ(negotiate(g, "br;q=1"), HTTP_COMPRESS_BR);
            const int expected_level = level > BROTLI_MAX_QUALITY ? BROTLI_DEFAULT_QUALITY : level;
            EXPECT_EQ(g.ctx->get_compression_level(), expected_level);
            ASSERT_TRUE(g.ctx->compress(body.data(), body.size()));
            EXPECT_EQ(g.ctx->compression_level, level);

            std::string expected(BrotliEncoderMaxCompressedSize(body.size()), '\0');
            size_t length = expected.size();
            ASSERT_EQ(BrotliEncoderCompress(expected_level,
                                            BROTLI_DEFAULT_WINDOW,
                                            BROTLI_DEFAULT_MODE,
                                            body.size(),
                                            reinterpret_cast<const uint8_t *>(body.data()),
                                            &length,
                                            reinterpret_cast<uint8_t *>(&expected[0])),
                      BROTLI_TRUE);
            ASSERT_EQ(g.ctx->zlib_buffer->length, length);
            EXPECT_EQ(memcmp(g.ctx->zlib_buffer->str, expected.data(), length), 0);
        }
    }
}
#endif

// ---------------------------------------------------------------------------
// Context: buffers and accessors
// ---------------------------------------------------------------------------
TEST(HttpContextBuffers, Http2DataBufferIsCreatedOnce) {
    ContextGuard g;
    EXPECT_EQ(g.ctx->get_http2_data_length(), 0u);

    swoole::String *buffer = g.ctx->get_http2_data_buffer();
    ASSERT_NE(buffer, nullptr);
    EXPECT_EQ(g.ctx->get_http2_data_buffer(), buffer);

    buffer->append("abcde", 5);
    EXPECT_EQ(g.ctx->get_http2_data_length(), 5u);
    // free() releases the buffer through the context; the guard's destructor checks that nothing leaks or crashes.
}

TEST(HttpContextBuffers, WriteBufferIsCreatedOnceForServerConnections) {
    ContextGuard g;
    swoole::String *buffer = g.ctx->get_write_buffer();
    ASSERT_NE(buffer, nullptr);
    EXPECT_EQ(g.ctx->get_write_buffer(), buffer);
    EXPECT_EQ(buffer->length, 0u);
}

TEST(HttpContextAccessors, SocketKindFollowsZsocket) {
    ContextGuard g;
    EXPECT_FALSE(g.ctx->is_co_socket());

    int marker = 0;
    g.ctx->private_data = &marker;
    EXPECT_EQ(g.ctx->get_async_server(), reinterpret_cast<swoole::Server *>(&marker));
    EXPECT_EQ(g.ctx->get_co_socket(), reinterpret_cast<decltype(g.ctx->get_co_socket())>(&marker));
    g.ctx->private_data = nullptr;

    ZVAL_UNDEF(&g.ctx->zsocket);  // anything that is not null counts as a coroutine socket
    EXPECT_TRUE(g.ctx->is_co_socket());
    ZVAL_NULL(&g.ctx->zsocket);
}

TEST(HttpContextAccessors, ContentLengthComesFromTheParser) {
    ContextGuard g;
    EXPECT_EQ(g.ctx->get_content_length(), 0u);
    g.ctx->parser.content_length = 1234;
    EXPECT_EQ(g.ctx->get_content_length(), 1234u);
}

TEST(HttpContextAccessors, UnavailableWithoutResponseObject) {
    ContextGuard g;
    ZVAL_UNDEF(&g.ctx->response.zobject);
    EXPECT_FALSE(g.ctx->is_available());
}

TEST(HttpContextCopy, CopiesSettingsAndSharesSocket) {
    ContextGuard from, to;
    from.ctx->parse_cookie = 1;
    from.ctx->parse_body = 1;
    from.ctx->parse_files = 0;
    from.ctx->enable_compression = 1;
    from.ctx->compression_level = 5;
    from.ctx->compression_min_length = 256;
    from.ctx->upload_tmp_dir = "/tmp/up";
    from.ctx->private_data = reinterpret_cast<void *>(0x1234);
    ZVAL_STR(&from.ctx->zsocket, zend_string_init("sock", 4, false));

    to.ctx->copy(from.ctx);
    EXPECT_EQ(to.ctx->parse_cookie, 1);
    EXPECT_EQ(to.ctx->parse_body, 1);
    EXPECT_EQ(to.ctx->parse_files, 0);
    EXPECT_EQ(to.ctx->enable_compression, 1);
    EXPECT_EQ(to.ctx->compression_level, 5);
    EXPECT_EQ(to.ctx->compression_min_length, 256u);
    EXPECT_EQ(to.ctx->upload_tmp_dir, "/tmp/up");
    EXPECT_EQ(to.ctx->private_data, from.ctx->private_data);
    // The copy owns its own reference to the socket zval.
    EXPECT_ZVAL_REFCOUNT(&from.ctx->zsocket, 2);

    // Both contexts release their reference in free(); drop the original string afterwards.
    from.ctx->private_data = nullptr;
    to.ctx->private_data = nullptr;
}

TEST(HttpContextMultipart, RegistersPreprocessedUploadsBeforeParsing) {
    ZvalGuard request;
    ASSERT_EQ(zend_eval_string("new class { public $tmpfiles = null; }", request.ptr(), "http_upload_test"), SUCCESS);

    const char path[] = "swoole-test-preprocessed-upload";
    const std::string packet =
        std::string(
            "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=test\r\n\r\n"
            "--test\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test.txt\"\r\n" SW_HTTP_UPLOAD_FILE
            ": ") +
        path + "\r\n\r\n\r\n--test--\r\n";

    ContextGuard g;
    ZVAL_COPY_VALUE(&g.ctx->request.zobject, request.ptr());
    g.ctx->adopt_preprocessed_uploads(packet.data(), packet.size());
    ZVAL_UNDEF(&g.ctx->request.zobject);

    ASSERT_NE(SG(rfc1867_uploaded_files), nullptr);
    zend::StringSetView uploads(SG(rfc1867_uploaded_files));
    ZstrGuard upload_path(path);
    EXPECT_TRUE(uploads.contains(upload_path.get()));
    uploads.erase(upload_path.get());

    EXPECT_TRUE(g.ctx->request.has_uploaded_files);
    zval *tmpfiles = zend::object_get(request.ptr(), ZEND_STRL("tmpfiles"));
    ASSERT_EQ(Z_TYPE_P(tmpfiles), IS_ARRAY);
    ASSERT_EQ(zend_hash_num_elements(Z_ARRVAL_P(tmpfiles)), 1u);
    zval *entry = zend_hash_index_find(Z_ARRVAL_P(tmpfiles), 0);
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(Z_TYPE_P(entry), IS_STRING);
    EXPECT_STREQ(Z_STRVAL_P(entry), path);
}

// ---------------------------------------------------------------------------
// Context: multipart boundary extraction
// ---------------------------------------------------------------------------
namespace {
struct Boundary {
    bool ok;
    std::string value;
};

Boundary find_boundary(ContextGuard &g, const char *header) {
    char *str = nullptr;
    int len = 0;
    bool ok = g.ctx->get_multipart_boundary(header, strlen(header), 0, &str, &len);
    return {ok, ok ? std::string(str, len) : std::string()};
}
}  // namespace

TEST(HttpContextMultipart, ExtractsBoundaryFromContentType) {
    ContextGuard g;
    auto r = find_boundary(g, "multipart/form-data; boundary=----WebKitFormBoundaryAbC");
    ASSERT_TRUE(r.ok);
    EXPECT_EQ(r.value, "----WebKitFormBoundaryAbC");

    r = find_boundary(g, "multipart/form-data; charset=utf-8; boundary=xyz; foo=bar");
    ASSERT_TRUE(r.ok);
    EXPECT_EQ(r.value, "xyz");  // stops at the next parameter

    r = find_boundary(g, "multipart/form-data; boundary=\"quoted value\"");
    ASSERT_TRUE(r.ok);
    EXPECT_EQ(r.value, "quoted value");  // surrounding quotes are removed
}

TEST(HttpContextMultipart, MissingBoundaryFlagsProtocolError) {
    ContextGuard g;
    EXPECT_FALSE(find_boundary(g, "multipart/form-data").ok);
    EXPECT_EQ(g.ctx->parser.error, HPE_INVALID_HEADER_TOKEN);

    ContextGuard h;
    EXPECT_FALSE(find_boundary(h, "multipart/form-data; boundary=").ok);
    EXPECT_FALSE(find_boundary(h, "multipart/form-data; charset=utf-8").ok);
}

TEST(HttpContextMultipart, ParserLifecycleIsIdempotent) {
    ContextGuard g;
    EXPECT_TRUE(g.ctx->init_multipart_parser("abc", 3));
    ASSERT_NE(g.ctx->mt_parser, nullptr);
    ASSERT_NE(g.ctx->multipart, nullptr);
    EXPECT_EQ(g.ctx->mt_parser->data, g.ctx);

    g.ctx->destroy_multipart_parser();
    EXPECT_EQ(g.ctx->mt_parser, nullptr);
    EXPECT_EQ(g.ctx->multipart, nullptr);
    g.ctx->destroy_multipart_parser();  // a second call is harmless
}
