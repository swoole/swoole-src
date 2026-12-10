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

#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#ifdef _MSC_VER
#include <intrin.h>
#endif
#elif defined(__ARM_NEON)
#include <arm_neon.h>
#endif

namespace swoole {
namespace simd {
namespace {

const char *find_scalar(const char *data, size_t length, const char *needle, size_t needle_length) {
    if (needle_length > length) {
        return nullptr;
    }
    const size_t candidates = length - needle_length + 1;
    for (size_t i = 0; i < candidates; i++) {
        if (data[i] == needle[0] && memcmp(data + i, needle, needle_length) == 0) {
            return data + i;
        }
    }
    return nullptr;
}

#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
const char *find_candidates(const char *data, const char *needle, size_t needle_length, unsigned candidates) {
    while (candidates != 0) {
#ifdef _MSC_VER
        unsigned long position;
        _BitScanForward(&position, candidates);
#else
        const auto position = static_cast<unsigned>(__builtin_ctz(candidates));
#endif
        if (memcmp(data + position, needle, needle_length) == 0) {
            return data + position;
        }
        candidates &= candidates - 1;
    }
    return nullptr;
}
#endif

}  // namespace

const char *string_find(const char *data, size_t length, const char *needle, size_t needle_length) {
    assert(needle_length > 0);
    if (needle_length == 0 || needle_length > length) {
        return nullptr;
    }
    if (needle_length == 1) {
        return static_cast<const char *>(memchr(data, needle[0], length));
    }
    const size_t candidates = length - needle_length + 1;
    size_t offset = 0;
#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
    const auto first = _mm_set1_epi8(needle[0]);
    const auto last = _mm_set1_epi8(needle[needle_length - 1]);
    for (; candidates - offset >= 16; offset += 16) {
        const auto heads = _mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(data + offset)), first);
        const auto tails =
            _mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(data + offset + needle_length - 1)), last);
        const auto mask = static_cast<unsigned>(_mm_movemask_epi8(_mm_and_si128(heads, tails)));
        if (mask != 0) {
            // Stop vector filtering once candidates become dense. Falling back
            // for the whole remainder avoids another helper call per block.
            if ((mask & (mask - 1)) != 0) {
                return find_scalar(data + offset, length - offset, needle, needle_length);
            }
            const char *match = find_candidates(data + offset, needle, needle_length, mask);
            if (match) {
                return match;
            }
        }
    }
#elif defined(__ARM_NEON)
    const auto first = vdupq_n_u8(static_cast<uint8_t>(needle[0]));
    const auto last = vdupq_n_u8(static_cast<uint8_t>(needle[needle_length - 1]));
    for (; candidates - offset >= 16; offset += 16) {
        const auto heads = vceqq_u8(vld1q_u8(reinterpret_cast<const uint8_t *>(data + offset)), first);
        const auto tails =
            vceqq_u8(vld1q_u8(reinterpret_cast<const uint8_t *>(data + offset + needle_length - 1)), last);
        const auto mask = vreinterpretq_u64_u8(vandq_u8(heads, tails));
        if (vgetq_lane_u64(mask, 0) || vgetq_lane_u64(mask, 1)) {
            if (vgetq_lane_u64(mask, 0) == UINT64_MAX || vgetq_lane_u64(mask, 1) == UINT64_MAX) {
                return find_scalar(data + offset, length - offset, needle, needle_length);
            }
            // Scan a matching block in byte order on either endian variant.
            if (const char *match = find_scalar(data + offset, 16 + needle_length - 1, needle, needle_length)) {
                return match;
            }
        }
    }
#endif
    return find_scalar(data + offset, length - offset, needle, needle_length);
}

}  // namespace simd
}  // namespace swoole
