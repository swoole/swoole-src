/* Internal Swoole header scanners, Apache License 2.0. */
#include <stdint.h>
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include "simd.h"

#if defined(SW_HAVE_X86_TARGET_INTRINSICS) && SW_HAVE_X86_TARGET_INTRINSICS
#include <immintrin.h>

__attribute__((target("sse4.2"))) static const unsigned char *llhttp__scan_value_sse42(const unsigned char *p,
                                                                                       const unsigned char *end) {
    const __m128i ranges = _mm_setr_epi8(9, 9, ' ', '~', (char) 0x80, (char) 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    while (end - p >= 16) {
        const __m128i input = _mm_loadu_si128((const __m128i *) p);
        const int count =
            _mm_cmpestri(ranges, 6, input, 16, _SIDD_UBYTE_OPS | _SIDD_CMP_RANGES | _SIDD_NEGATIVE_POLARITY);
        if (count != 16) {
            p += count;
            break;
        }
        // Keep the next block address independent of the vector-to-scalar
        // result on the full-match path (the same principle as llparse #75).
        p += 16;
    }
    return p;
}

__attribute__((target("sse4.2"))) static const unsigned char *llhttp__scan_field_sse42(const unsigned char *p,
                                                                                       const unsigned char *end) {
    const __m128i ranges =
        _mm_setr_epi8('!', '!', '#', '\'', '*', '+', '-', '.', '0', '9', 'A', 'Z', '^', 'z', '|', '|');
    const __m128i tilde = _mm_setr_epi8('~', '~', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    while (end - p >= 16) {
        const __m128i input = _mm_loadu_si128((const __m128i *) p);
        int count = _mm_cmpestri(ranges, 16, input, 16, _SIDD_UBYTE_OPS | _SIDD_CMP_RANGES | _SIDD_NEGATIVE_POLARITY);
        if (count == 16) {
            p += 16;
            continue;
        }
        if (count == 0) {
            count = _mm_cmpestri(tilde, 2, input, 16, _SIDD_UBYTE_OPS | _SIDD_CMP_RANGES | _SIDD_NEGATIVE_POLARITY);
            if (count == 16) {
                p += 16;
                continue;
            }
        }
        if (count == 0) {
            break;
        }
        p += count;
    }
    return p;
}
#endif

#if defined(__ARM_NEON)
#include <arm_neon.h>

static inline const unsigned char *llhttp__scan_value_neon(const unsigned char *p, const unsigned char *end) {
    while (end - p >= 16) {
        const uint8x16_t input = vld1q_u8(p);
        uint8x16_t valid = vceqq_u8(input, vdupq_n_u8(9));
        valid = vorrq_u8(valid, vandq_u8(vcgeq_u8(input, vdupq_n_u8(' ')), vcleq_u8(input, vdupq_n_u8('~'))));
        valid = vorrq_u8(valid, vcgeq_u8(input, vdupq_n_u8(0x80)));
        const uint64x2_t bits = vreinterpretq_u64_u8(valid);
        // Leave a mixed block to the scalar loop: no endian-dependent bit scan
        // and no undefined ctzll(0) for an all-valid block.
        if (vgetq_lane_u64(bits, 0) != UINT64_MAX || vgetq_lane_u64(bits, 1) != UINT64_MAX) {
            break;
        }
        p += 16;
    }
    return p;
}
#endif

#ifdef __wasm_simd128__
#include <wasm_simd128.h>

static const unsigned char *llhttp__scan_value_wasm(const unsigned char *p, const unsigned char *end) {
    while (end - p >= 16) {
        const v128_t input = wasm_v128_load(p);
        const v128_t spaces =
            wasm_v128_and(wasm_u8x16_ge(input, wasm_i8x16_splat(' ')), wasm_u8x16_le(input, wasm_i8x16_splat('~')));
        const v128_t high = wasm_u8x16_ge(input, wasm_i8x16_splat((int8_t) 0x80));
        const v128_t valid = wasm_v128_or(wasm_i8x16_eq(input, wasm_i8x16_splat(9)), wasm_v128_or(spaces, high));
        const unsigned invalid = ~(unsigned) wasm_i8x16_bitmask(valid) & 0xffffu;
        if (invalid != 0) {
            p += __builtin_ctz(invalid);
            break;
        }
        p += 16;
    }
    return p;
}
#endif

const unsigned char *llhttp__scan_header_value_blocks(const unsigned char *p, const unsigned char *end) {
#if defined(SW_HAVE_X86_TARGET_INTRINSICS) && SW_HAVE_X86_TARGET_INTRINSICS
    if (__builtin_cpu_supports("sse4.2")) {
        return llhttp__scan_value_sse42(p, end);
    }
#elif defined(__ARM_NEON)
    return llhttp__scan_value_neon(p, end);
#elif defined(__wasm_simd128__)
    return llhttp__scan_value_wasm(p, end);
#endif
    return p;
}

const unsigned char *llhttp__scan_header_field_blocks(const unsigned char *p, const unsigned char *end) {
#if defined(SW_HAVE_X86_TARGET_INTRINSICS) && SW_HAVE_X86_TARGET_INTRINSICS
    if (__builtin_cpu_supports("sse4.2")) {
        return llhttp__scan_field_sse42(p, end);
    }
#endif
    return p;
}
