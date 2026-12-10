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

#pragma once

#include <cstddef>
#include <cstdint>

namespace swoole {
namespace simd {

constexpr size_t not_found = static_cast<size_t>(-1);
enum class HttpHeaderError { None, Newline, Nul };

// SIMD-optimized byte-range operations. Callers do not select an ISA.
// Unsupported build targets and CPUs retain compatible fallback implementations.
size_t http_find_request_target_end(const char *data, size_t length);
size_t http_find_header_end(const char *data, size_t length);
HttpHeaderError http_find_header_error(const char *data, size_t length);
void websocket_mask(char *data, size_t length, const char *mask_key);
// Internal datagram dispatch hash. CRC32C on every backend; not PHP crc32().
uint32_t hash_crc32c(const char *data, size_t length);
const char *string_find(const char *data, size_t length, const char *needle, size_t needle_length);

}  // namespace simd
}  // namespace swoole
