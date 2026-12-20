/* Opaque bounded-scanner interface; backend selection is private to llhttp.c. */
#ifndef SWOOLE_LLHTTP_SIMD_H
#define SWOOLE_LLHTTP_SIMD_H

#ifdef __cplusplus
extern "C" {
#endif

const unsigned char *llhttp__scan_header_value_blocks(const unsigned char *p, const unsigned char *end);
const unsigned char *llhttp__scan_header_field_blocks(const unsigned char *p, const unsigned char *end);

static inline int llhttp__scan_has_field_block(const unsigned char *p, const unsigned char *end) {
    return end - p >= 64;
}

static inline int llhttp__scan_has_value_block(const unsigned char *p, const unsigned char *end) {
#ifdef __wasm_simd128__
    return end - p >= 16;
#else
    return llhttp__scan_has_field_block(p, end);
#endif
}

static inline const unsigned char *llhttp__scan_header_value(const unsigned char *p, const unsigned char *end) {
    return llhttp__scan_has_value_block(p, end) ? llhttp__scan_header_value_blocks(p, end) : p;
}

static inline const unsigned char *llhttp__scan_header_field(const unsigned char *p, const unsigned char *end) {
    return llhttp__scan_has_field_block(p, end) ? llhttp__scan_header_field_blocks(p, end) : p;
}

#ifdef __cplusplus
}
#endif
#endif
