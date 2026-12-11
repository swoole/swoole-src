/* Compile/link probe only: never execute target-specific code while configuring. */
#include <immintrin.h>

__attribute__((target("sse4.2"))) static int check_sse42(const char *data) {
    __m128i input = _mm_loadu_si128((const __m128i *) data);
    return _mm_cmpestri(input, 16, input, 16, _SIDD_CMP_EQUAL_EACH);
}

__attribute__((target("avx2"))) static int check_avx2(const char *data) {
    __m256i input = _mm256_loadu_si256((const __m256i *) data);
    return _mm256_movemask_epi8(input);
}

int main(void) {
    const char data[32] = {0};
    int result = 0;
    __builtin_cpu_init();
    if (__builtin_cpu_supports("sse4.2")) {
        result += check_sse42(data);
    }
    if (__builtin_cpu_supports("avx2")) {
        result += check_avx2(data);
    }
    return result;
}
