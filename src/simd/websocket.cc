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

#include "swoole_websocket.h"
#include "swoole_simd.h"
#include "internal.h"

#if defined(SW_HAVE_X86_TARGET_INTRINSICS) && SW_HAVE_X86_TARGET_INTRINSICS
#include <immintrin.h>
#elif defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#elif defined(__ARM_NEON)
#include <arm_neon.h>
#endif

namespace swoole {
namespace simd {

static inline uint32_t load_uint32(const char *data) {
    uint32_t value;
    memcpy(&value, data, sizeof(value));
    return value;
}

static inline uint64_t load_uint64(const char *data) {
    uint64_t value;
    memcpy(&value, data, sizeof(value));
    return value;
}

static inline void mask_words(char *data, size_t len, const char *mask_key, uint32_t key) {
    const uint64_t mask_key64 = (static_cast<uint64_t>(key) << 32) | key;
    const size_t words = len / sizeof(uint64_t);
    size_t i = 0;
    for (; i < words; i++) {
        uint64_t block = load_uint64(data + i * sizeof(uint64_t));
        block ^= mask_key64;
        memcpy(data + i * sizeof(uint64_t), &block, sizeof(block));
    }
    for (i = words * sizeof(uint64_t); i < len; i++) {
        data[i] ^= mask_key[i % SW_WEBSOCKET_MASK_LEN];
    }
}

static inline size_t mask_blocks128(char *data, size_t len, uint32_t key) {
    size_t i = 0;
#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
    const auto pattern = _mm_set1_epi32(static_cast<int32_t>(key));
    for (; len - i >= 16; i += 16) {
        const auto block = _mm_loadu_si128(reinterpret_cast<const __m128i *>(data + i));
        _mm_storeu_si128(reinterpret_cast<__m128i *>(data + i), _mm_xor_si128(block, pattern));
    }
#elif defined(__ARM_NEON)
#if defined(__AARCH64EL__) || defined(__ARMEL__)
    const auto pattern = vreinterpretq_u8_u32(vdupq_n_u32(key));
#else
    const uint32_t words[] = {key, key, key, key};
    const auto pattern = vld1q_u8(reinterpret_cast<const uint8_t *>(words));
#endif
    for (; len - i >= 16; i += 16) {
        const auto block = vld1q_u8(reinterpret_cast<const uint8_t *>(data + i));
        vst1q_u8(reinterpret_cast<uint8_t *>(data + i), veorq_u8(block, pattern));
    }
#endif
    return i;
}

#if defined(SW_HAVE_X86_TARGET_INTRINSICS) && SW_HAVE_X86_TARGET_INTRINSICS
__attribute__((target("avx2"),
               aligned(32))) static void mask_blocks256(char *data, size_t len, uint32_t key, const char *mask_key) {
    const auto pattern = _mm256_set1_epi32(static_cast<int32_t>(key));
    size_t i = 0;
    for (; len - i >= 32; i += 32) {
        const auto block = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(data + i));
        _mm256_storeu_si256(reinterpret_cast<__m256i *>(data + i), _mm256_xor_si256(block, pattern));
    }
    mask_words(data + i, len - i, mask_key, key);
}
#endif

// Keep vector dispatch off the small-frame path.
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#elif defined(_MSC_VER)
__declspec(noinline)
#endif
static void websocket_mask_large(char *data, size_t len, const char *mask_key) {
    using detail::MaskBackend;
    const uint32_t key = load_uint32(mask_key);
    size_t i = 0;
    detail::MaskCapabilities available{false, false};
#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2) || defined(__ARM_NEON)
    // These instructions belong to the configured ABI baseline. Other build
    // targets leave this capability false and retain the ordinary word loop.
    available.vector128 = true;
#endif
#if defined(SW_HAVE_X86_TARGET_INTRINSICS) && SW_HAVE_X86_TARGET_INTRINSICS
    if (len >= detail::websocket_mask_min_256) {
        // The compiler already caches CPU features. A local static adds an initialization guard.
        available.vector256 = __builtin_cpu_supports("avx2");
    }
#endif
    const auto backend = detail::websocket_select_mask_backend(len, available);
#if defined(SW_HAVE_X86_TARGET_INTRINSICS) && SW_HAVE_X86_TARGET_INTRINSICS
    if (backend == MaskBackend::Vector256) {
        // Finish the tail in the AVX2 function so the dispatcher can tail-call it.
        return mask_blocks256(data, len, key, mask_key);
    }
#endif
    if (backend == MaskBackend::Vector128) {
        i = mask_blocks128(data, len, key);
    }
    mask_words(data + i, len - i, mask_key, key);
}

void websocket_mask(char *data, size_t len, const char *mask_key) {
    if (len >= detail::websocket_mask_min_128) {
        websocket_mask_large(data, len, mask_key);
        return;
    }
    mask_words(data, len, mask_key, load_uint32(mask_key));
}

}  // namespace simd
}  // namespace swoole
