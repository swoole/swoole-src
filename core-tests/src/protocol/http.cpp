/*
  +----------------------------------------------------------------------+
  | Swoole                                                               |
  +----------------------------------------------------------------------+
  | This source file is subject to version 2.0 of the Apache license,    |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | http://www.apache.org/licenses/LICENSE-2.0.html                      |
  | If you did not receive a copy of the Apache2.0 license and are unable|
  | to obtain it through the world-wide-web, please send a note to       |
  | license@swoole.com so we can mail you a copy immediately.            |
  +----------------------------------------------------------------------+
  | Author: Tianfeng Han  <rango@swoole.com>                             |
  +----------------------------------------------------------------------+
*/

#include "test_core.h"
#include "swoole_base64.h"
#include "swoole_http.h"
#include "swoole_proxy.h"
#include "swoole_server.h"

#include <array>
#include <limits>

using swoole::HttpProxy;
using swoole::http_server::url_decode;
using swoole::http_server::url_encode;

namespace {
using EncodedUrl = std::unique_ptr<char, decltype(&sw_free)>;
}

TEST(http_url, empty_input_has_a_terminator) {
    EncodedUrl encoded(url_encode("", 0), sw_free);
    ASSERT_NE(encoded, nullptr);
    EXPECT_STREQ(encoded.get(), "");

    char decoded[] = "x";
    EXPECT_EQ(url_decode(decoded, 0), 0u);
    EXPECT_EQ(decoded[0], '\0');
}

TEST(http_url, unreserved_characters_remain_literal) {
    const std::string input = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
    EncodedUrl encoded(url_encode(input.data(), input.size()), sw_free);
    ASSERT_NE(encoded, nullptr);
    EXPECT_EQ(input, encoded.get());
}

TEST(http_url, reserved_characters_and_binary_bytes_are_percent_encoded) {
    const char input[] = " :/?#[]@!$&'()*+,;=\"\\\0\xff";
    EncodedUrl encoded(url_encode(input, sizeof(input) - 1), sw_free);
    ASSERT_NE(encoded, nullptr);
    EXPECT_STREQ(encoded.get(), "%20%3A%2F%3F%23%5B%5D%40%21%24%26%27%28%29%2A%2B%2C%3B%3D%22%5C%00%FF");
}

TEST(http_url, encode_respects_the_explicit_input_length) {
    EncodedUrl encoded(url_encode("a b?ignored", 3), sw_free);
    ASSERT_NE(encoded, nullptr);
    EXPECT_STREQ(encoded.get(), "a%20b");
}

TEST(http_url, every_byte_round_trips_including_embedded_nuls) {
    std::string input;
    for (unsigned int c = 0; c < 256; c++) {
        input.push_back(static_cast<char>(c));
    }
    EncodedUrl encoded(url_encode(input.data(), input.size()), sw_free);
    ASSERT_NE(encoded, nullptr);
    EXPECT_EQ(strlen(encoded.get()), 636u);
    EXPECT_EQ(url_decode(encoded.get(), strlen(encoded.get())), input.size());
    EXPECT_MEMEQ(encoded.get(), input.data(), input.size());
    EXPECT_EQ(encoded.get()[input.size()], '\0');
}

TEST(http_url, decode_accepts_both_hex_cases_and_preserves_malformed_escapes) {
    const std::vector<std::pair<std::string, std::string>> cases = {
        {"a+b%2Bc%20d", "a b+c d"},
        {"%41%4a%4A%7e%7E", "AJJ~~"},
        {"%00%Ff%ff", std::string("\0\xff\xff", 3)},
        {"%", "%"},
        {"%A", "%A"},
        {"%GG%4G%G4", "%GG%4G%G4"},
        {"%%41", "%A"},
        {"%\200A%F\377", "%\200A%F\377"},
    };
    for (const auto &entry : cases) {
        auto decoded = entry.first;
        SCOPED_TRACE(entry.first);
        EXPECT_EQ(url_decode(&decoded[0], decoded.size()), entry.second.size());
        EXPECT_MEMEQ(decoded.data(), entry.second.data(), entry.second.size());
        EXPECT_EQ(decoded[entry.second.size()], '\0');
    }
}

TEST(http_url, decode_respects_the_input_boundary) {
    std::array<char, 7> decoded{{'%', '4', '1', '+', 'B', '?', '!'}};
    EXPECT_EQ(url_decode(decoded.data(), 5), 3u);
    EXPECT_STREQ(decoded.data(), "A B");
    EXPECT_EQ(decoded[5], '?');
    EXPECT_EQ(decoded[6], '!');
}

TEST(http_url, impossible_lengths_fail_before_reading_input) {
    const size_t maximum = std::numeric_limits<size_t>::max();
    for (const size_t length : {(maximum - 1) / 3 + 1, maximum}) {
        EXPECT_EXIT(
            {
                errno = 0;
                auto *encoded = url_encode("x", length);
                _exit(encoded == nullptr && errno == EOVERFLOW ? 0 : 1);
            },
            testing::ExitedWithCode(0),
            "");
    }
}

TEST(http_url, allocation_failure_returns_null) {
    EXPECT_EXIT(
        {
            SwooleG.std_allocator.malloc = [](size_t) -> void * {
                errno = ENOMEM;
                return nullptr;
            };
            auto *encoded = url_encode("a b", 3);
            _exit(encoded == nullptr && errno == ENOMEM ? 0 : 1);
        },
        testing::ExitedWithCode(0),
        "");
}

TEST(http_proxy, pack_rejects_header_injection) {
    std::unique_ptr<HttpProxy> proxy(HttpProxy::create("127.0.0.1", 8080, "", ""));
    swoole::String buffer(SW_BUFFER_SIZE_STD);
    proxy->target_host = "example.com";
    proxy->target_port = 443;

    size_t n = proxy->pack(&buffer, "example.com");
    ASSERT_GT(n, 0u);
    ASSERT_EQ(std::string(buffer.str, n).find("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"), 0u);

    for (const char *bad : {"a.com\r\nX-Evil: 1", "a.com\n", "a b", "a.com/x", "user@a.com", ""}) {
        proxy->target_host = bad;
        ASSERT_EQ(proxy->pack(&buffer, "example.com"), 0u) << bad;
        proxy->target_host = "example.com";
        ASSERT_EQ(proxy->pack(&buffer, bad), 0u) << bad;
    }
}

TEST(http_proxy, format_http_authority) {
    EXPECT_EQ(swoole::format_http_authority("2001:db8::1", 443, true), "[2001:db8::1]");
    EXPECT_EQ(swoole::format_http_authority("::ffff:192.0.2.1", 8443, true), "[::ffff:192.0.2.1]:8443");
    EXPECT_EQ(swoole::format_http_authority("[::1]", 80, false), "[::1]");
    EXPECT_EQ(swoole::format_http_authority("example.test", 443, false), "example.test:443");
    EXPECT_EQ(swoole::format_http_authority("127.0.0.1", 80, true), "127.0.0.1:80");
}

TEST(http_proxy, pack_brackets_ipv6_hosts) {
    std::unique_ptr<HttpProxy> proxy(HttpProxy::create("127.0.0.1", 8080, "", ""));
    swoole::String buffer(SW_BUFFER_SIZE_STD);
    proxy->target_port = 443;

    proxy->target_host = "::1";
    size_t n = proxy->pack(&buffer, "::1");
    ASSERT_GT(n, 0u);
    ASSERT_EQ(std::string(buffer.str, n).find("CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n"), 0u);

    n = proxy->pack(&buffer, "example.test");
    ASSERT_GT(n, 0u);
    ASSERT_EQ(std::string(buffer.str, n).find("CONNECT [::1]:443 HTTP/1.1\r\nHost: example.test:443\r\n"), 0u);

    proxy->target_host = "example.test";
    n = proxy->pack(&buffer, "::1");
    ASSERT_GT(n, 0u);
    ASSERT_EQ(std::string(buffer.str, n).find("CONNECT example.test:443 HTTP/1.1\r\nHost: [::1]:443\r\n"), 0u);

    proxy->target_host = "[::1]";
    n = proxy->pack(&buffer, "[::1]");
    ASSERT_GT(n, 0u);
    ASSERT_EQ(std::string(buffer.str, n).find("CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n"), 0u);
}

TEST(http_proxy, pack_keeps_long_credentials_and_never_truncates) {
    const std::string user(300, 'u');
    const std::string pwd(400, 'p');
    std::unique_ptr<HttpProxy> proxy(HttpProxy::create("127.0.0.1", 8080, user, pwd));
    proxy->target_host = "example.com";
    proxy->target_port = 443;

    std::string decoded(1024, '\0');
    auto auth = proxy->get_auth_str();
    size_t n = swoole::base64_decode(auth.c_str(), auth.length(), &decoded[0]);
    ASSERT_EQ(std::string(decoded.c_str(), n), user + ":" + pwd);

    swoole::String large(SW_BUFFER_SIZE_BIG);
    ASSERT_GT(proxy->pack(&large, "example.com"), 0u);

    // A request that does not fit is refused instead of being sent cut off.
    swoole::String small(128);
    ASSERT_EQ(proxy->pack(&small, "example.com"), 0u);
    proxy->target_host = std::string(SW_BUFFER_SIZE_BIG, 'h');
    ASSERT_EQ(proxy->pack(&large, "example.com"), 0u);
}

TEST(http_proxy, parse_response) {
    size_t response_length = 0;

    ASSERT_EQ(HttpProxy::parse_response(SW_STRL("HTTP/1."), &response_length), SW_HTTP_PROXY_RESPONSE_WAIT);
    ASSERT_EQ(HttpProxy::parse_response(SW_STRL("not-http"), &response_length), SW_HTTP_PROXY_RESPONSE_ERROR);
    ASSERT_EQ(HttpProxy::parse_response(SW_STRL("HTTP/1.1 200 Connection established\r\n"), &response_length),
              SW_HTTP_PROXY_RESPONSE_WAIT);
    ASSERT_EQ(HttpProxy::parse_response(SW_STRL("HTTP/1.1 407 Proxy Authentication Required\r\n"), &response_length),
              SW_HTTP_PROXY_RESPONSE_ERROR);
    ASSERT_EQ(HttpProxy::parse_response(SW_STRL("HTTP/1.1 2000 OK\r\n\r\n"), &response_length),
              SW_HTTP_PROXY_RESPONSE_ERROR);
    ASSERT_EQ(HttpProxy::parse_response(SW_STRL("HTTP/2 200 OK\r\n\r\n"), &response_length),
              SW_HTTP_PROXY_RESPONSE_ERROR);

    const char response_1_0[] = "HTTP/1.0 200\r\n\r\n";
    ASSERT_EQ(HttpProxy::parse_response(SW_STRL(response_1_0), &response_length), SW_HTTP_PROXY_RESPONSE_READY);
    ASSERT_EQ(response_length, sizeof(response_1_0) - 1);

    const char response[] = "HTTP/1.1 200 OK\r\nProxy-Agent: test\r\n\r\nTUNNEL DATA";
    ASSERT_EQ(HttpProxy::parse_response(SW_STRL(response), &response_length), SW_HTTP_PROXY_RESPONSE_READY);
    ASSERT_EQ(response_length, sizeof("HTTP/1.1 200 OK\r\nProxy-Agent: test\r\n\r\n") - 1);

    const char response_without_reason[] = "HTTP/1.1 200\r\n\r\n";
    ASSERT_EQ(HttpProxy::parse_response(SW_STRL(response_without_reason), &response_length),
              SW_HTTP_PROXY_RESPONSE_READY);
    ASSERT_EQ(response_length, sizeof(response_without_reason) - 1);
}

TEST(http_request, parse_decimal_u64) {
    using swoole::http_server::parse_decimal_u64;
    auto parse = [](const char *s, uint64_t *v) { return parse_decimal_u64(s, s + strlen(s), v); };
    uint64_t v = 0;

    for (const char *s : {"42", " 42", "\t42 ", "042"}) {
        v = 0;
        EXPECT_TRUE(parse(s, &v)) << s;
        EXPECT_EQ(v, 42u) << s;
    }
    EXPECT_TRUE(parse("0", &v));
    EXPECT_EQ(v, 0u);
    EXPECT_TRUE(parse("18446744073709551615", &v));
    EXPECT_EQ(v, UINT64_MAX);

    for (const char *s : {"",
                          " ",
                          "42abc",
                          "0x2a",
                          "-1",
                          "+42",
                          "4 2",
                          "42, 42",
                          "18446744073709551616",
                          "99999999999999999999"}) {
        EXPECT_FALSE(parse(s, &v)) << s;
    }

    // The range end, not a NUL terminator, bounds the parse.
    const char buf[] = "42\r\n";
    EXPECT_TRUE(parse_decimal_u64(buf, buf + 2, &v));
    EXPECT_FALSE(parse_decimal_u64(buf, buf + 3, &v));
}

TEST(http_request, empty_header_value_stops_at_line_end) {
    for (const char *ows : {"", " \t "}) {
        swoole::String buffer("GET / HTTP/1.1\r\nHost: localhost\r\nIf-Range:");
        buffer.append(ows, strlen(ows));
        buffer.append('\r');
        swoole::http_server::Request request;
        request.buffer_ = &buffer;
        ASSERT_EQ(request.get_protocol(), SW_OK);
        ASSERT_EQ(request.get_header_length(), SW_ERR);

        buffer.append(SW_STRL("\nRange: \tbytes=0-1 \t\r\nIf-Match:\r\n\r\n"));
        ASSERT_EQ(request.get_header_length(), SW_OK);
        EXPECT_TRUE(request.get_header("If-Range").empty());
        EXPECT_EQ(request.get_header("range"), "bytes=0-1");
        EXPECT_TRUE(request.get_header("If-Match").empty());
    }
}

TEST(http_request, header_lookup_uses_complete_field_names_and_first_value) {
    swoole::String buffer("GET /   HTTP/1.1\r\nrAnGe:\tbytes=0-1 \t\r\nRange: bytes=2-3\r\n"
                          "X-If-Match: *\r\nCookie: If-Match: *\r\nIf-Range: \t\r\nIf-Range: other\r\n\r");
    swoole::http_server::Request request;
    request.buffer_ = &buffer;
    ASSERT_EQ(request.get_protocol(), SW_OK);
    ASSERT_EQ(request.get_header_length(), SW_ERR);
    EXPECT_TRUE(request.get_header("Range").empty());

    buffer.append(SW_STRL("\nGET /next HTTP/1.1\r\nIf-Match: *\r\n\r\n"));
    ASSERT_EQ(request.get_header_length(), SW_OK);
    EXPECT_EQ(request.get_header("Range"), "bytes=0-1");
    EXPECT_TRUE(request.get_header("If-Range").empty());
    EXPECT_TRUE(request.get_header("If-Match").empty());
}

TEST(http_request, multipart_framing_growth_is_bounded_per_chunk) {
    for (const size_t chunk_size : {1u, 7u, 1024u}) {
        SCOPED_TRACE(chunk_size);
        swoole::Server server(swoole::Server::MODE_BASE);
        swoole::http_server::Request request;
        request.buffer_ = new swoole::String("POST / HTTP/1.1\r\nHost: localhost\r\n"
                                             "Content-Type: multipart/form-data; boundary=b\r\n"
                                             "Content-Length: 1048576\r\n\r\n");

        ASSERT_EQ(request.get_protocol(), SW_OK);
        ASSERT_EQ(request.get_header_length(), SW_OK);
        request.parse_header_info();
        ASSERT_NE(request.form_data_, nullptr);
        request.max_length_ = 4096;
        ASSERT_TRUE(request.init_multipart_parser(&server));

        // Empty parts bypass the header and data callbacks, including when their boundaries are fragmented.
        std::string body = "--b\r\n";
        while (body.size() < 4 * request.max_length_) {
            body += "\r\n\r\n--b\r\n";
        }
        size_t offset = 0;
        while (offset < body.size() && !request.too_large) {
            ASSERT_LE(request.form_data_->multipart_buffer_->length, request.max_length_);
            const size_t length = std::min(chunk_size, body.size() - offset);
            swoole::String chunk(body.data() + offset, length);
            ASSERT_TRUE(request.parse_multipart_data(&chunk));
            offset += length;
        }
        EXPECT_TRUE(request.too_large);
        EXPECT_TRUE(request.excepted);
        EXPECT_FALSE(request.tried_to_dispatch);
        EXPECT_LT(offset, body.size());
        EXPECT_GT(request.form_data_->multipart_buffer_->length, request.max_length_);
        // One chunk and a partially buffered boundary may cross the limit before the check runs.
        EXPECT_LE(request.form_data_->multipart_buffer_->length, request.max_length_ + chunk_size + 16);

        request.destroy_multipart_parser();
        delete request.buffer_;
        request.buffer_ = nullptr;
    }
}

TEST(http_request, multipart_content_type_scan_stays_in_header_block) {
    // The receive buffer is not a C string: a NUL inside the value must not end the search for its line end.
    for (const std::string &tail : {std::string("\r\nContent-Length: 0"), std::string()}) {
        const std::string value("\0; boundary=x", 13);
        const std::string header =
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data" + value + tail + "\r\n\r\n";
        swoole::http_server::Request request;
        request.buffer_ = new swoole::String(header.data(), header.size());

        ASSERT_EQ(request.get_protocol(), SW_OK);
        ASSERT_EQ(request.get_header_length(), SW_OK);
        request.parse_header_info();
        ASSERT_NE(request.form_data_, nullptr);
        EXPECT_EQ(std::string(request.form_data_->multipart_boundary_buf, request.form_data_->multipart_boundary_len),
                  value);
        delete request.buffer_;
        request.buffer_ = nullptr;
    }
}
