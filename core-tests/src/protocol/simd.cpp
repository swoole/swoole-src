#include "test_core.h"
#include "swoole_simd.h"
#include "swoole_websocket.h"
#include "thirdparty/llhttp/simd.h"
#include "src/simd/internal.h"

#include <random>

#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif

using swoole::simd::HttpHeaderError;

namespace {
HttpHeaderError scalar_error(const char *data, size_t length) {
    for (size_t i = 0; i < length; i++) {
        if (data[i] == '\r' || data[i] == '\n') {
            return HttpHeaderError::Newline;
        }
        if (data[i] == '\0') {
            return HttpHeaderError::Nul;
        }
    }
    return HttpHeaderError::None;
}
}  // namespace

TEST(simd, websocket_mask_dispatch_at_vector_boundaries) {
    using swoole::simd::detail::MaskBackend;
    using swoole::simd::detail::websocket_mask_min_128;
    using swoole::simd::detail::websocket_mask_min_256;
    using swoole::simd::detail::websocket_select_mask_backend;
    for (const size_t length : {size_t(0),
                                websocket_mask_min_128 - 1,
                                websocket_mask_min_128,
                                websocket_mask_min_128 + 1,
                                websocket_mask_min_256 - 1,
                                websocket_mask_min_256,
                                websocket_mask_min_256 + 1,
                                size_t(65536)}) {
        SCOPED_TRACE(length);
        const auto baseline = length < websocket_mask_min_128 ? MaskBackend::Scalar : MaskBackend::Vector128;
        EXPECT_EQ(websocket_select_mask_backend(length, {false, false}), MaskBackend::Scalar);
        EXPECT_EQ(websocket_select_mask_backend(length, {true, false}), baseline);
        EXPECT_EQ(websocket_select_mask_backend(length, {true, true}),
                  length < websocket_mask_min_256 ? baseline : MaskBackend::Vector256);
    }
    EXPECT_EQ(websocket_select_mask_backend(websocket_mask_min_128, {false, true}), MaskBackend::Scalar);
}

TEST(simd, request_target_scan_preserves_first_delimiter_and_binary_bytes) {
    std::mt19937 random(20261212);
    for (size_t n = 0; n < 6000; n++) {
        std::string data(random() % 1025, 'x');
        for (auto &byte : data) {
            byte = static_cast<char>(random());
        }
        size_t expected = swoole::simd::not_found;
        for (size_t i = 0; i < data.size(); i++) {
            if (data[i] == ' ' || data[i] == '\r' || data[i] == '\n') {
                expected = i;
                break;
            }
        }
        EXPECT_EQ(swoole::simd::http_find_request_target_end(data.data(), data.size()), expected);
    }
}

TEST(simd, scans_match_scalar_for_binary_and_dense_input) {
    std::mt19937 random(20261209);
    for (size_t i = 0; i < 30000; i++) {
        std::string data(random() % 513, 'x');
        for (auto &c : data) {
            c = static_cast<char>(random());
        }
        if (data.size() >= 4 && i % 2) {
            data.replace(random() % (data.size() - 3), 4, "\r\n\r\n");
        }
        ASSERT_EQ(swoole::simd::http_find_header_end(data.data(), data.size()),
                  swoole::simd::detail::http_find_header_end_scalar(data.data(), data.size()));
        ASSERT_EQ(swoole::simd::http_find_header_error(data.data(), data.size()),
                  scalar_error(data.data(), data.size()));
    }
    for (const char c : {'\r', '\n', '\0'}) {
        std::string data(4096, c);
        EXPECT_EQ(swoole::simd::http_find_header_end(data.data(), data.size()), swoole::simd::not_found);
    }
}

TEST(simd, header_end_preserves_first_match_across_dense_scan_handoff) {
    for (size_t length : {63, 64, 65, 96}) {
        // A gap of seven bytes before the fourth LF triggers the vector scan, eight resets the count.
        for (size_t gap : {1, 7, 8}) {
            std::string prefix = "xxx\nx\nx\n";
            prefix.append(gap - 1, 'x');
            prefix += "\r\n";
            // Overlap the fourth LF, then cover every vector alignment and truncated tail.
            for (size_t pos = prefix.size() - 2; pos <= length; pos++) {
                std::string data = prefix;
                data.resize(pos, 'x');
                data += "\r\n\r\n\r\n";
                data.resize(length, 'x');
                ASSERT_EQ(swoole::simd::http_find_header_end(data.data(), length),
                          swoole::simd::detail::http_find_header_end_scalar(data.data(), length))
                    << "length=" << length << ", gap=" << gap << ", pos=" << pos;
            }
        }
    }
}

TEST(simd, header_error_preserves_first_invalid_byte) {
    for (size_t length = 1; length <= 80; length++) {
        for (size_t nul = 0; nul < length; nul++) {
            for (size_t line = 0; line < length; line++) {
                std::string data(length, 'x');
                data[nul] = '\0';
                data[line] = line % 2 ? '\r' : '\n';
                ASSERT_EQ(swoole::simd::http_find_header_error(data.data(), length), scalar_error(data.data(), length));
            }
        }
    }
}

TEST(simd, substring_search_preserves_binary_and_first_match_semantics) {
    std::mt19937 random(20261211);
    for (size_t test = 0; test < 6000; test++) {
        std::string data(random() % 1025, 'x');
        std::string needle(1 + random() % 64, 'x');
        for (auto &byte : data) {
            byte = static_cast<char>(random() % 8);
        }
        for (auto &byte : needle) {
            byte = static_cast<char>(random() % 8);
        }
        if (data.size() >= needle.size() && test % 2) {
            const size_t offset = random() % (data.size() - needle.size() + 1);
            data.replace(offset, needle.size(), needle);
        }
        const auto offset = data.find(needle);
        const char *expected = offset == std::string::npos ? nullptr : data.data() + offset;
        ASSERT_EQ(swoole::simd::string_find(data.data(), data.size(), needle.data(), needle.size()), expected);
        ASSERT_EQ(swoole_strnstr(data.data(), data.size(), needle.data(), needle.size()), expected);
    }
    for (size_t offset = 0; offset < 80; offset++) {
        std::string data(128, 'x');
        data.replace(offset, 4, "\r\n\r\n");
        data.replace(offset + 4, 4, "\r\n\r\n");
        EXPECT_EQ(swoole::simd::string_find(data.data(), data.size(), "\r\n\r\n", 4), data.data() + offset);
    }
}

TEST(simd, substring_search_continues_after_dense_false_candidates) {
    // Every position in the first block matches both ends of "aba".
    std::string data(96, 'x');
    data.replace(0, 18, 18, 'a');
    EXPECT_EQ(swoole::simd::string_find(data.data(), data.size(), "aba", 3), nullptr);

    for (size_t offset : {8, 15, 16, 31, 32, 89}) {
        auto input = data;
        input.replace(offset, 5, "ababa");
        EXPECT_EQ(swoole::simd::string_find(input.data(), input.size(), "aba", 3), input.data() + offset);
        EXPECT_EQ(swoole_strnpos(input.data(), input.size(), "aba", 3), static_cast<ssize_t>(offset));
    }
}

TEST(simd, llhttp_value_scanner_preserves_every_byte_class) {
    for (size_t offset = 0; offset < 32; offset++) {
        for (size_t position = 0; position < 96; position++) {
            for (unsigned byte = 0; byte < 256; byte++) {
                std::string data(offset + 160, 'x');
                data[offset + position] = static_cast<char>(byte);
                const auto begin = reinterpret_cast<const unsigned char *>(data.data()) + offset;
                const auto end = begin + 160;
                const auto scanned = llhttp__scan_header_value(begin, end);
                const bool allowed = byte == 9 || (byte >= 32 && byte != 127);
                ASSERT_GE(scanned, begin);
                ASSERT_LE(scanned, allowed ? end : begin + position);
                const bool token = (byte >= '0' && byte <= '9') || (byte >= 'A' && byte <= 'Z') ||
                                   (byte >= 'a' && byte <= 'z') ||
                                   (byte != 0 && strchr("!#$%&'*+-.^_`|~", static_cast<int>(byte)) != nullptr);
                const auto field = llhttp__scan_header_field(begin, end);
                ASSERT_GE(field, begin);
                ASSERT_LE(field, token ? end : begin + position);
            }
        }
    }
}

#ifndef _WIN32
TEST(simd, substring_search_bounds_both_haystack_and_needle) {
    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    auto memory =
        static_cast<char *>(mmap(nullptr, page * 4, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    ASSERT_NE(memory, MAP_FAILED);
    ASSERT_EQ(mprotect(memory + page, page, PROT_NONE), 0);
    ASSERT_EQ(mprotect(memory + page * 3, page, PROT_NONE), 0);
    for (size_t length = 0; length <= 256; length++) {
        auto data = memory + page - length;
        for (size_t needle_length = 1; needle_length <= 32; needle_length++) {
            auto needle = memory + page * 3 - needle_length;
            memset(data, 'x', length);
            memset(needle, 'n', needle_length);
            const char *expected = nullptr;
            if (needle_length <= length) {
                memcpy(data + length - needle_length, needle, needle_length);
                expected = data + length - needle_length;
            }
            EXPECT_EQ(swoole::simd::string_find(data, length, needle, needle_length), expected);
            EXPECT_EQ(swoole_strnstr(data, length, needle, needle_length), expected);
        }
    }
    EXPECT_EQ(munmap(memory, page * 4), 0);
}

TEST(simd, scans_and_masks_stay_inside_guarded_buffers) {
    const size_t page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    auto memory =
        static_cast<char *>(mmap(nullptr, page_size * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    ASSERT_NE(memory, MAP_FAILED);
    ASSERT_EQ(mprotect(memory + page_size, page_size, PROT_NONE), 0);
    const char key[] = {0x12, 0x34, 0x56, 0x78};
    for (size_t length = 0; length <= 512; length++) {
        char *data = memory + page_size - length;
        memset(data, 'x', length);
        EXPECT_EQ(swoole::simd::http_find_request_target_end(data, length), swoole::simd::not_found);
        EXPECT_EQ(swoole::simd::http_find_header_end(data, length), swoole::simd::not_found);
        EXPECT_EQ(swoole::simd::http_find_header_error(data, length), HttpHeaderError::None);
        if (length > 0) {
            const auto begin = reinterpret_cast<const unsigned char *>(data);
            const auto end = begin + length;
            EXPECT_LE(llhttp__scan_header_value(begin, end), end);
        }
        swoole::simd::websocket_mask(data, length, key);
        swoole::simd::websocket_mask(data, length, key);
        EXPECT_EQ(std::string(data, length), std::string(length, 'x'));
    }
    EXPECT_EQ(munmap(memory, page_size * 2), 0);
}
#endif
