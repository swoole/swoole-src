/* Compile/link probe only; do not raise the extension's instruction-set baseline. */
#include <cstdint>

#if defined(__i386__) || defined(__x86_64__)
#include <nmmintrin.h>

__attribute__((target("sse4.2"))) static uint32_t check_crc32c() {
    uint32_t crc = _mm_crc32_u8(_mm_crc32_u32(0, 1), 1);
#ifdef __x86_64__
    crc = static_cast<uint32_t>(_mm_crc32_u64(crc, 1));
#endif
    return crc;
}

int main() {
    __builtin_cpu_init();
    return __builtin_cpu_supports("sse4.2") ? check_crc32c() : 0;
}

#elif defined(__aarch64__) && defined(__AARCH64EL__) && defined(__linux__)
#include <arm_acle.h>
#include <asm/hwcap.h>
#include <sys/auxv.h>

#ifdef __clang__
__attribute__((target("crc")))
#else
__attribute__((target("+crc")))
#endif
static uint32_t check_crc32c() {
    return __crc32cb(__crc32cd(0, 1), 1);
}

int main() {
    return (getauxval(AT_HWCAP) & HWCAP_CRC32) != 0 ? check_crc32c() : 0;
}

#else
#error No supported runtime-dispatched CRC32C backend for this target
#endif
