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

namespace swoole {
namespace simd {
namespace detail {

size_t http_find_header_end_scalar(const char *data, size_t length);

constexpr size_t websocket_mask_min_128 = 128;
constexpr size_t websocket_mask_min_256 = 256;

enum class MaskBackend { Scalar, Vector128, Vector256 };

struct MaskCapabilities {
    bool vector128;
    bool vector256;
};

constexpr MaskBackend websocket_select_mask_backend(size_t length, MaskCapabilities available) {
    return length >= websocket_mask_min_256 && available.vector256   ? MaskBackend::Vector256
           : length >= websocket_mask_min_128 && available.vector128 ? MaskBackend::Vector128
                                                                     : MaskBackend::Scalar;
}

}  // namespace detail
}  // namespace simd
}  // namespace swoole
