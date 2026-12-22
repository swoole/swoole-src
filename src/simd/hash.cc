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

#if defined(SW_HAVE_CRC32C_INTRINSICS) && SW_HAVE_CRC32C_INTRINSICS
#if defined(__i386__) || defined(__x86_64__)
#include <nmmintrin.h>
#elif defined(__aarch64__) && defined(__AARCH64EL__) && defined(__linux__)
#include <arm_acle.h>
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif
#endif

namespace swoole {
namespace simd {
namespace {

struct Crc32cTable {
    uint32_t values[256];

    constexpr Crc32cTable() : values{} {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t value = i;
            for (unsigned bit = 0; bit < 8; bit++) {
                value = (value >> 1) ^ ((value & 1) ? 0x82f63b78u : 0);
            }
            values[i] = value;
        }
    }
};

constexpr Crc32cTable crc32c_table{};

uint32_t crc32c_update_scalar(uint32_t crc, const unsigned char *data, size_t length) {
    for (size_t i = 0; i < length; i++) {
        crc = (crc >> 8) ^ crc32c_table.values[(crc ^ data[i]) & 0xff];
    }
    return crc;
}

#if defined(SW_HAVE_CRC32C_INTRINSICS) && SW_HAVE_CRC32C_INTRINSICS
#if defined(__i386__) || defined(__x86_64__)

// This is an internal datagram hash, not PHP's IEEE crc32() checksum.
__attribute__((target("sse4.2"))) uint32_t crc32c_x86(const unsigned char *data, size_t length) {
    uint32_t crc = 0xffffffffu;
#ifdef __x86_64__
    uint64_t state = crc;
    while (length >= 8) {
        uint64_t word;
        memcpy(&word, data, sizeof(word));
        state = _mm_crc32_u64(state, word);
        data += 8;
        length -= 8;
    }
    crc = static_cast<uint32_t>(state);
#else
    while (length >= 4) {
        uint32_t word;
        memcpy(&word, data, sizeof(word));
        crc = _mm_crc32_u32(crc, word);
        data += 4;
        length -= 4;
    }
#endif
    while (length > 0) {
        crc = _mm_crc32_u8(crc, *data++);
        length--;
    }
    return ~crc;
}

#elif defined(__aarch64__) && defined(__AARCH64EL__) && defined(__linux__)

// Preserve the translation unit's CPU features so GCC can inline fortified memcpy.
#ifdef __clang__
__attribute__((target("crc")))
#else
__attribute__((target("+crc")))
#endif
uint32_t crc32c_arm(const unsigned char *data, size_t length) {
    uint32_t crc = 0xffffffffu;
    while (length >= 8) {
        uint64_t word;
        memcpy(&word, data, sizeof(word));
        crc = __crc32cd(crc, word);
        data += 8;
        length -= 8;
    }
    while (length > 0) {
        crc = __crc32cb(crc, *data++);
        length--;
    }
    return ~crc;
}

#endif
#endif

}  // namespace

uint32_t hash_crc32c(const char *data, size_t length) {
    const auto bytes = reinterpret_cast<const unsigned char *>(data);
#if defined(SW_HAVE_CRC32C_INTRINSICS) && SW_HAVE_CRC32C_INTRINSICS
#if defined(__i386__) || defined(__x86_64__)
    if (length >= 8) {
        static const bool available = __builtin_cpu_supports("sse4.2");
        if (available) {
            return crc32c_x86(bytes, length);
        }
    }
#elif defined(__aarch64__) && defined(__AARCH64EL__) && defined(__linux__)
    if (length >= 8) {
        static const bool available = (getauxval(AT_HWCAP) & HWCAP_CRC32) != 0;
        if (available) {
            return crc32c_arm(bytes, length);
        }
    }
#endif
#endif
    return ~crc32c_update_scalar(0xffffffffu, bytes, length);
}

}  // namespace simd
}  // namespace swoole
