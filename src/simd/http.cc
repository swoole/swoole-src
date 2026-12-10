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
  | license@php.net so we can mail you a copy immediately.               |
  +----------------------------------------------------------------------+
  | Author: Tianfeng Han  <rango@swoole.com>                             |
  +----------------------------------------------------------------------+
*/

#include "swoole.h"
#include "swoole_simd.h"
#include "internal.h"

#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#elif defined(__ARM_NEON)
#include <arm_neon.h>
#endif

namespace swoole {
namespace simd {

size_t detail::http_find_header_end_scalar(const char *data, size_t length) {
    for (size_t i = 0; length - i >= 4; i++) {
        if (memcmp(data + i, "\r\n\r\n", 4) == 0) {
            return i + 4;
        }
    }
    return not_found;
}

static inline HttpHeaderError http_find_header_error_scalar(const char *data, size_t length) {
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

using detail::http_find_header_end_scalar;

static size_t http_find_header_end_vector(const char *data, size_t length) {
    size_t i = 0;
#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
    const auto cr = _mm_set1_epi8('\r');
    const auto lf = _mm_set1_epi8('\n');
    for (; length - i >= 19; i += 16) {
        const auto a = _mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(data + i)), cr);
        const auto b = _mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(data + i + 1)), lf);
        const auto c = _mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(data + i + 2)), cr);
        const auto d = _mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(data + i + 3)), lf);
        if (_mm_movemask_epi8(_mm_and_si128(_mm_and_si128(a, b), _mm_and_si128(c, d)))) {
            return i + http_find_header_end_scalar(data + i, 19);
        }
    }
#elif defined(__ARM_NEON)
    const auto cr = vdupq_n_u8('\r');
    const auto lf = vdupq_n_u8('\n');
    for (; length - i >= 19; i += 16) {
        const auto p = reinterpret_cast<const uint8_t *>(data + i);
        const auto a = vceqq_u8(vld1q_u8(p), cr);
        const auto b = vceqq_u8(vld1q_u8(p + 1), lf);
        const auto c = vceqq_u8(vld1q_u8(p + 2), cr);
        const auto d = vceqq_u8(vld1q_u8(p + 3), lf);
        const auto matches = vreinterpretq_u64_u8(vandq_u8(vandq_u8(a, b), vandq_u8(c, d)));
        if (vgetq_lane_u64(matches, 0) || vgetq_lane_u64(matches, 1)) {
            return i + http_find_header_end_scalar(data + i, 19);
        }
    }
#endif
    const size_t result = http_find_header_end_scalar(data + i, length - i);
    return result == not_found ? not_found : i + result;
}

static size_t http_find_header_end_large(const char *data, size_t length) {
#if defined(__ARM_NEON)
    return http_find_header_end_vector(data, length);
#else
    const char *p = data + 3;
    const char *end = data + length;
    unsigned dense = 0;
    while (p < end) {
        const char *next = static_cast<const char *>(memchr(p, '\n', end - p));
        if (!next) {
            return not_found;
        }
        if (next[-3] == '\r' && next[-2] == '\n' && next[-1] == '\r') {
            return next - data + 1;
        }
        dense = next - p < 8 ? dense + 1 : 0;
        if (dense == 4) {
            const size_t offset = next - data - 2;
            const size_t result = http_find_header_end_vector(data + offset, length - offset);
            return result == not_found ? not_found : offset + result;
        }
        p = next + 1;
    }
    return not_found;
#endif
}

static HttpHeaderError http_find_header_error_large(const char *data, size_t length) {
    size_t i = 0;
#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
    const auto cr = _mm_set1_epi8('\r');
    const auto lf = _mm_set1_epi8('\n');
    const auto nul = _mm_setzero_si128();
    for (; length - i >= 16; i += 16) {
        const auto input = _mm_loadu_si128(reinterpret_cast<const __m128i *>(data + i));
        const auto lines = _mm_or_si128(_mm_cmpeq_epi8(input, cr), _mm_cmpeq_epi8(input, lf));
        if (_mm_movemask_epi8(_mm_or_si128(lines, _mm_cmpeq_epi8(input, nul)))) {
            break;
        }
    }
#elif defined(__ARM_NEON)
    for (; length - i >= 16; i += 16) {
        const auto input = vld1q_u8(reinterpret_cast<const uint8_t *>(data + i));
        const auto lines = vorrq_u8(vceqq_u8(input, vdupq_n_u8('\r')), vceqq_u8(input, vdupq_n_u8('\n')));
        const auto invalid = vreinterpretq_u64_u8(vorrq_u8(lines, vceqq_u8(input, vdupq_n_u8(0))));
        if (vgetq_lane_u64(invalid, 0) || vgetq_lane_u64(invalid, 1)) {
            break;
        }
    }
#endif
    return http_find_header_error_scalar(data + i, length - i);
}

size_t http_find_header_end(const char *data, size_t length) {
    return length < 64 ? http_find_header_end_scalar(data, length) : http_find_header_end_large(data, length);
}

HttpHeaderError http_find_header_error(const char *data, size_t length) {
    return length < 16 ? http_find_header_error_scalar(data, length) : http_find_header_error_large(data, length);
}

size_t http_find_request_target_end(const char *data, size_t length) {
    size_t i = 0;
#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
    const auto space = _mm_set1_epi8(' ');
    const auto cr = _mm_set1_epi8('\r');
    const auto lf = _mm_set1_epi8('\n');
    for (; length - i >= 16; i += 16) {
        const auto input = _mm_loadu_si128(reinterpret_cast<const __m128i *>(data + i));
        const auto line = _mm_or_si128(_mm_cmpeq_epi8(input, cr), _mm_cmpeq_epi8(input, lf));
        if (_mm_movemask_epi8(_mm_or_si128(line, _mm_cmpeq_epi8(input, space)))) {
            break;
        }
    }
#elif defined(__ARM_NEON)
    const auto space = vdupq_n_u8(' ');
    const auto cr = vdupq_n_u8('\r');
    const auto lf = vdupq_n_u8('\n');
    for (; length - i >= 16; i += 16) {
        const auto input = vld1q_u8(reinterpret_cast<const uint8_t *>(data + i));
        const auto line = vorrq_u8(vceqq_u8(input, cr), vceqq_u8(input, lf));
        const auto matches = vreinterpretq_u64_u8(vorrq_u8(line, vceqq_u8(input, space)));
        if (vgetq_lane_u64(matches, 0) || vgetq_lane_u64(matches, 1)) {
            break;
        }
    }
#endif
    for (; i < length; i++) {
        if (data[i] == ' ' || data[i] == '\r' || data[i] == '\n') {
            return i;
        }
    }
    return not_found;
}

}  // namespace simd
}  // namespace swoole
