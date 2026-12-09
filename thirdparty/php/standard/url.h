/*
 * Copyright © 1999–2026, The PHP Group and Contributors.
 * Copyright © 1999–2026, Zend Technologies Ltd., a subsidiary company of Perforce Software, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived from
 *    this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#pragma once

#include "php_swoole_cxx.h"

namespace swoole {
namespace http {

// Adapted from PHP's ext/standard/url.c::php_url_decode_ex().
// @ownership OWNED  Borrow path; share ordinary paths. At the first '%', '+' or
// embedded NUL, allocate once, copy the unchanged prefix and decode the rest.
// strcspn uses the string's trailing NUL; the decoder keeps the explicit length.
static inline zend_string *decode_path(zend_string *path) {
    const char *data = ZSTR_VAL(path);
    const size_t length = ZSTR_LEN(path);
    const size_t prefix = strcspn(data, "%+");
    if (prefix == length) {
        return zend_string_copy(path);
    }
    zend::String decoded(zend_string_alloc(length, false), false);
    memcpy(decoded.val(), data, prefix);
    char *dest = decoded.val() + prefix;
    data += prefix;
    size_t remaining = length - prefix;
    auto hex_value = [](unsigned char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        const int lower = c | 0x20;
        return lower >= 'a' && lower <= 'f' ? lower - 'a' + 10 : -1;
    };
    while (remaining--) {
        if (*data == '+') {
            *dest = ' ';
        } else if (*data == '%' && remaining >= 2) {
            const int high = hex_value(data[1]);
            const int low = hex_value(data[2]);
            if (high >= 0 && low >= 0) {
                *dest = static_cast<char>((high << 4) | low);
                data += 2;
                remaining -= 2;
            } else {
                *dest = *data;
            }
        } else {
            *dest = *data;
        }
        data++;
        dest++;
    }
    decoded.truncate(dest - decoded.val());
    return decoded.detach();
}

}  // namespace http
}  // namespace swoole
