#include "test_zend.h"

using namespace swoole::test;

TEST(HttpPath, PlainPathSharesAnOwnedReference) {
    ZstrGuard input("/api/catalog/items");
    {
        zend::String result(swoole::http::decode_path(input.get()), false);
        EXPECT_EQ(result.get(), input.get());
        EXPECT_ZSTR_REFCOUNT(input.get(), 2);
    }
    EXPECT_ZSTR_REFCOUNT(input.get(), 1);
}

TEST(HttpPath, DecodingPreservesPlusPercentAndBinarySemantics) {
    struct Case {
        std::string input;
        std::string expected;
    };
    const Case cases[] = {
        {"/a+b", "/a b"},
        {"/a%2Fb", "/a/b"},
        {"/%E4%B8%AD", "/\xe4\xb8\xad"},
        {"/%25%2B+", "/%+ "},
        {"/bad%zz%2", "/bad%zz%2"},
        {"/a%00b", std::string("/a\0b", 4)},
        {std::string("/a\0%20b", 7), std::string("/a\0 b", 5)},
    };
    for (const auto &test : cases) {
        ZstrGuard input(test.input.data(), test.input.size());
        zend::String result(swoole::http::decode_path(input.get()), false);
        EXPECT_NE(result.get(), input.get());
        EXPECT_EQ(result.to_std_string(), test.expected);
        EXPECT_EQ(result.val()[result.len()], '\0');
        EXPECT_EQ(std::string(ZSTR_VAL(input.get()), ZSTR_LEN(input.get())), test.input);
    }
}

TEST(HttpPath, EncodedInternedInputIsNeverModified) {
    zend_interned_strings_switch_storage(false);
    zend_string *input = zend_string_init_interned(ZEND_STRL("/immutable%20path"), true);
    zend_interned_strings_switch_storage(true);
    zend::String result(swoole::http::decode_path(input), false);
    EXPECT_NE(result.get(), input);
    EXPECT_EQ(result.to_std_string(), "/immutable path");
    EXPECT_STREQ(ZSTR_VAL(input), "/immutable%20path");
}

TEST(HttpPath, EveryEscapeBytePairMatchesPhpUrlDecode) {
    for (unsigned int high = 0; high < 256; high++) {
        for (unsigned int low = 0; low < 256; low++) {
            std::string raw = "/prefix%";
            raw.push_back(static_cast<char>(high));
            raw.push_back(static_cast<char>(low));
            raw += "+tail%2F%00";
            ZstrGuard input(raw.data(), raw.size());
            zend::String expected(raw);
            expected.truncate(php_url_decode(expected.val(), expected.len()));
            zend::String actual(swoole::http::decode_path(input.get()), false);
            ASSERT_EQ(actual.to_std_string(), expected.to_std_string()) << high << ',' << low;
            ASSERT_EQ(actual.val()[actual.len()], '\0');
            ASSERT_EQ(std::string(ZSTR_VAL(input.get()), ZSTR_LEN(input.get())), raw);
        }
    }
}
