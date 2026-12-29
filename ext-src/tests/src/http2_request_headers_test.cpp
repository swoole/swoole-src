#include "test_zend.h"

using RequestHeaders = swoole::http2::RequestHeaders;
using Field = RequestHeaders::Field;

static Field parse_field(RequestHeaders &headers, const std::string &name, const std::string &value) {
    nghttp2_nv nv = {reinterpret_cast<uint8_t *>(const_cast<char *>(name.data())),
                     reinterpret_cast<uint8_t *>(const_cast<char *>(value.data())),
                     name.size(),
                     value.size(),
                     NGHTTP2_NV_FLAG_NONE};
    return headers.parse(nv);
}

TEST(Http2RequestHeaders, RequiresCompletePseudoHeadersInAnyOrder) {
    RequestHeaders headers;
    EXPECT_FALSE(headers.complete());
    EXPECT_EQ(parse_field(headers, ":path", "/items?q=1"), Field::PATH);
    EXPECT_EQ(parse_field(headers, ":authority", "localhost"), Field::AUTHORITY);
    EXPECT_TRUE(headers.has_authority());
    EXPECT_EQ(parse_field(headers, ":scheme", "https"), Field::SCHEME);
    EXPECT_FALSE(headers.complete());
    EXPECT_EQ(parse_field(headers, ":method", "GET"), Field::METHOD);
    EXPECT_TRUE(headers.complete());
    EXPECT_EQ(sizeof(headers), 2u);
}

TEST(Http2RequestHeaders, RejectsDuplicateAndMisorderedPseudoHeaders) {
    RequestHeaders duplicate;
    EXPECT_EQ(parse_field(duplicate, ":method", "GET"), Field::METHOD);
    EXPECT_EQ(parse_field(duplicate, ":method", "POST"), Field::INVALID);
    RequestHeaders ordered;
    EXPECT_EQ(parse_field(ordered, "x-test", "value"), Field::REGULAR);
    EXPECT_EQ(parse_field(ordered, ":method", "GET"), Field::INVALID);
}

TEST(Http2RequestHeaders, ConnectAndOptionsAreCaseSensitive) {
    for (const auto *method : {"CONNECT", "connect", "Connect"}) {
        RequestHeaders headers;
        EXPECT_EQ(parse_field(headers, ":method", method), Field::METHOD);
        EXPECT_EQ(parse_field(headers, ":authority", "localhost:443"), Field::AUTHORITY);
        EXPECT_EQ(headers.complete(), std::string(method) == "CONNECT");
    }
    for (const auto *method : {"OPTIONS", "options", "Options", "GET"}) {
        RequestHeaders headers;
        EXPECT_EQ(parse_field(headers, ":method", method), Field::METHOD);
        EXPECT_EQ(parse_field(headers, ":scheme", "HTTP"), Field::SCHEME);
        EXPECT_EQ(parse_field(headers, ":path", "*"), Field::PATH);
        EXPECT_EQ(parse_field(headers, "host", "localhost"), Field::HOST);
        EXPECT_FALSE(headers.has_authority());
        EXPECT_EQ(headers.complete(), std::string(method) == "OPTIONS");
    }
}

TEST(Http2RequestHeaders, RejectsInvalidInitialNamesAndValues) {
    const std::pair<std::string, std::string> invalid[] = {
        {"", "value"},
        {":", "value"},
        {"Host", "localhost"},
        {"x test", "value"},
        {"x-test", " leading"},
        {"x-test", "trailing\t"},
        {"x-test", "a\r\nb"},
        {"x-test", std::string("a\0b", 3)},
        {"x-test", "a\x7f"},
        {":method", "G ET"},
        {":method", "GET:"},
        {":scheme", "1http"},
        {":scheme", "http:"},
        {":path", "/a b"},
        {":path", "/a#b"},
        {":path", "/a\tb"},
        {":authority", "localhost/path"},
        {"host", "user@localhost"},
        {"connection", "close"},
        {"te", "gzip"},
    };
    for (const auto &field : invalid) {
        RequestHeaders headers;
        EXPECT_EQ(parse_field(headers, field.first, field.second), Field::INVALID) << field.first;
    }
    RequestHeaders headers;
    EXPECT_EQ(parse_field(headers, "x-empty", ""), Field::REGULAR);
    EXPECT_EQ(parse_field(headers, "x-test", "a \tb\x80"), Field::REGULAR);
    EXPECT_EQ(parse_field(headers, "te", "Trailers"), Field::REGULAR);
}

TEST(Http2RequestHeaders, AuthorityRulesDependOnSchemeRatherThanFieldOrder) {
    for (bool authority_first : {false, true}) {
        RequestHeaders headers;
        if (authority_first) {
            EXPECT_EQ(parse_field(headers, ":authority", "user@localhost"), Field::AUTHORITY);
        }
        EXPECT_EQ(parse_field(headers, ":method", "GET"), Field::METHOD);
        EXPECT_EQ(parse_field(headers, ":scheme", "http"), Field::SCHEME);
        EXPECT_EQ(parse_field(headers, ":path", "/"), Field::PATH);
        if (!authority_first) {
            EXPECT_EQ(parse_field(headers, ":authority", "user@localhost"), Field::AUTHORITY);
        }
        EXPECT_FALSE(headers.complete());
    }
    RequestHeaders custom;
    EXPECT_EQ(parse_field(custom, ":method", "GET"), Field::METHOD);
    EXPECT_EQ(parse_field(custom, ":scheme", "custom+v1.0"), Field::SCHEME);
    EXPECT_EQ(parse_field(custom, ":path", "item"), Field::PATH);
    EXPECT_TRUE(custom.complete());
}

TEST(Http2RequestHeaders, CustomSchemeCanHaveAnEmptyPath) {
    RequestHeaders headers;
    EXPECT_EQ(parse_field(headers, ":method", "GET"), Field::METHOD);
    EXPECT_EQ(parse_field(headers, ":scheme", "custom"), Field::SCHEME);
    EXPECT_EQ(parse_field(headers, ":path", ""), Field::PATH);
    EXPECT_TRUE(headers.complete());
}
