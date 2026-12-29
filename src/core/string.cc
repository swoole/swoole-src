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
 | license@swoole.com so we can mail you a copy immediately.            |
 +----------------------------------------------------------------------+
 | Author: Tianfeng Han  <rango@swoole.com>                             |
 +----------------------------------------------------------------------+
 */

#include "swoole_string.h"
#include "swoole_base64.h"

#include <memory>
#include <stdexcept>

namespace swoole {

static size_t aligned_string_capacity(size_t size) {
    if (sw_unlikely(size > SIZE_MAX - (SW_DEFAULT_ALIGNMENT - 1))) {
        throw std::length_error("string capacity is too large");
    }
    return SW_MEM_ALIGNED_SIZE(size);
}

size_t String::checked_add(size_t left, size_t right) {
    if (sw_unlikely(right > SIZE_MAX - left)) {
        throw std::length_error("string length is too large");
    }
    return left + right;
}

size_t String::growth_capacity(size_t current, size_t required) {
    size_t capacity = current == 0 ? SW_DEFAULT_ALIGNMENT : current;
    do {
        if (capacity > SIZE_MAX / 2) {
            return aligned_string_capacity(required);
        }
        capacity *= 2;
    } while (capacity < required);
    return aligned_string_capacity(capacity);
}

void String::alloc(size_t _size, const Allocator *_allocator) {
    if (_allocator == nullptr) {
        _allocator = sw_std_allocator();
    }

    _size = aligned_string_capacity(_size);
    length = 0;
    size = _size;
    offset = 0;
    str = (char *) _allocator->malloc(_size);
    allocator = _allocator;

    if (sw_unlikely(str == nullptr)) {
        throw std::bad_alloc();
    }
}

void String::move(String &&src) {
    str = src.str;
    length = src.length;
    offset = src.offset;
    size = src.size;
    allocator = src.allocator;

    src.str = nullptr;
    src.length = 0;
    src.size = 0;
    src.offset = 0;
}

String &String::operator=(const String &src) {
    if (sw_unlikely(&src == this)) {
        return *this;
    }
    const auto source_allocator = src.allocator ? src.allocator : sw_std_allocator();
    if (str && src.str && allocator == source_allocator && size >= SW_MAX(src.size, src.length)) {
        if (src.length > 0) {
            memmove(str, src.str, src.length);
        }
        length = src.length;
        offset = src.offset;
        return *this;
    }

    String replacement(src);
    *this = std::move(replacement);
    return *this;
}

String::String(const String &src) : String() {
    if (!src.str) {
        allocator = src.allocator;
        return;
    }
    alloc(SW_MAX(src.size, src.length), src.allocator);
    if (src.length > 0) {
        memcpy(str, src.str, src.length);
    }
    length = src.length;
    offset = src.offset;
}

String &String::operator=(String &&src) noexcept {
    if (sw_unlikely(&src == this)) {
        return *this;
    }
    if (allocator && str) {
        allocator->free(str);
    }
    move(std::move(src));
    return *this;
}

void String::append(const String &append_str) {
    size_t new_size = checked_add(length, append_str.length);
    if (new_size > size) {
        reserve(new_size);
    }

    if (append_str.length > 0) {
        memcpy(str + length, append_str.str, append_str.length);
    }
    length = new_size;
}

void String::write(off_t _offset, const String &write_str) {
    write(_offset, write_str.str, write_str.length);
}

void String::write(off_t _offset, const char *write_str, size_t _length) {
    if (sw_unlikely(_offset < 0)) {
        throw std::out_of_range("string write offset must not be negative");
    }
    if (sw_unlikely(static_cast<uintmax_t>(_offset) > SIZE_MAX)) {
        throw std::length_error("string write offset is too large");
    }
    size_t new_length = checked_add(static_cast<size_t>(_offset), _length);
    if (new_length > size) {
        reserve(new_length);
    }

    if (_length > 0) {
        memcpy(str + _offset, write_str, _length);
    }
    if (new_length > length) {
        length = new_length;
    }
}

void String::grow(size_t incr_value) {
    const size_t new_length = checked_add(length, incr_value);
    if (sw_unlikely(incr_value > 0 && new_length >= size)) {
        reserve(growth_capacity(size, new_length));
    }
    length = new_length;
}

String String::substr(size_t _offset, size_t len) const {
    if (_offset > length || len > length - _offset) {
        return {};
    }
    String _substr(len);
    _substr.append(str + _offset, len);
    return _substr;
}

char *String::pop(size_t init_size) {
    assert(length >= (size_t) offset);

    char *val = str;
    size_t _length = length - offset;
    size_t alloc_size = aligned_string_capacity(_length == 0 ? init_size : SW_MAX(_length, init_size));

    auto new_val = static_cast<char *>(allocator->malloc(alloc_size));
    if (sw_unlikely(new_val == nullptr)) {
        throw std::bad_alloc();
    }

    str = new_val;
    size = alloc_size;
    length = _length;
    if (length > 0) {
        memcpy(new_val, val + offset, length);
    }
    offset = 0;

    return val;
}

/**
 * migrate data to head, [offset, length - offset] -> [0, length - offset]
 */
void String::reduce(off_t _offset) {
    assert(_offset >= 0 && (size_t) _offset <= length);
    if (sw_unlikely(_offset == 0)) {
        return;
    }
    length -= _offset;
    offset = 0;
    if (length == 0) {
        return;
    }
    memmove(str, str + _offset, length);
}

void String::print(bool print_value) const {
    if (print_value) {
        printf("String[length=%zu,size=%zu,offset=%jd]=%.*s\n", length, size, (intmax_t) offset, (int) length, str);
    } else {
        printf("String[length=%zu,size=%zu,offset=%jd]=%p\n", length, size, (intmax_t) offset, str);
    }
}

void String::append(int value) {
    char buf[16];
    int s_len = swoole_itoa(buf, value);

    append(buf, static_cast<size_t>(s_len));
}

void String::append(const char *append_str, size_t _length) {
    size_t new_size = checked_add(length, _length);
    if (new_size > size) {
        reserve(new_size);
    }

    if (_length > 0) {
        memcpy(str + length, append_str, _length);
    }
    length = new_size;
}

void String::append(std::initializer_list<Part> parts) {
    size_t new_length = length;
    for (const auto &part : parts) {
        new_length = checked_add(new_length, part.length);
    }

    auto copy_parts = [&](char *dest) {
        size_t pos = length;
        for (const auto &part : parts) {
            if (part.length > 0) {
                memcpy(dest + pos, part.data, part.length);
                pos += part.length;
            }
        }
    };
    if (sw_unlikely(new_length > size)) {
        // A part can point into our current storage. Keep it alive until the last copy.
        String expanded(growth_capacity(size, new_length), allocator);
        if (length > 0) {
            memcpy(expanded.str, str, length);
        }
        copy_parts(expanded.str);
        expanded.offset = offset;
        *this = std::move(expanded);
    } else {
        copy_parts(str);
    }
    length = new_length;
}

bool String::append_random_bytes(size_t _length, bool base64) {
    size_t new_size = checked_add(length, _length);
    size_t base_encode_size;

    if (base64) {
        const size_t groups = checked_add(_length, 2) / 3;
        if (sw_unlikely(groups > (SIZE_MAX - 1) / 4)) {
            throw std::length_error("base64 string length is too large");
        }
        base_encode_size = groups * 4 + 1;
        new_size = checked_add(new_size, base_encode_size);
    }

    if (new_size > size) {
        const size_t page_size = swoole_pagesize();
        const size_t doubled_size = checked_add(new_size, new_size);
        reserve(checked_add(doubled_size, page_size - 1) / page_size * page_size);
    }

    size_t n = swoole_random_bytes(str + length, _length);
    if (n != _length) {
        return false;
    }

    if (base64) {
        std::unique_ptr<char[]> out(new char[base_encode_size]);
        n = base64_encode((uchar *) str + length, _length, out.get());
        memcpy(str + length, out.get(), n);
    }

    length += n;

    return true;
}

void String::reserve(size_t new_size) {
    if (size == 0) {
        alloc(new_size, allocator);
        return;
    }

    new_size = aligned_string_capacity(new_size);
    auto new_str = static_cast<char *>(allocator->realloc(str, new_size));
    if (sw_unlikely(new_str == nullptr)) {
        throw std::bad_alloc();
    }

    str = new_str;
    size = new_size;
}

char *String::release() {
    char *tmp = str;
    str = nullptr;
    size = 0;
    length = 0;
    offset = 0;
    return tmp;
}

void String::repeat(const char *data, size_t len, size_t n) {
    assert(n > 0);
    if (len == 0 || n == 0) {
        return;
    }
    if (sw_unlikely(n > (SIZE_MAX - length) / len)) {
        throw std::length_error("repeated string is too large");
    }
    const size_t repeated_length = len * n;
    const size_t new_length = length + repeated_length;
    if (new_length > size) {
        reserve(new_length);
    }
    char *destination = str + length;
    if (len == 1) {
        memset(destination, data[0], repeated_length);
    } else {
        memcpy(destination, data, len);
        size_t filled = len;
        while (filled < repeated_length) {
            const size_t bytes = std::min(filled, repeated_length - filled);
            memcpy(destination + filled, destination, bytes);
            filled += bytes;
        }
    }
    length = new_length;
}

/**
 * @return retval
 * 1. less than zero, the execution of the string_split function was terminated prematurely
 * 2. equal to zero, eof was not found in the target string
 * 3. greater than zero, 0 to retval has eof in the target string, and the position of retval is eof
 */
ssize_t String::split(const char *delimiter, size_t delimiter_length, const StringExplodeHandler &handler) {
#ifdef SW_LOG_TRACE_OPEN
    static int count;
    count++;
#endif
    const char *start_addr = str + offset;
    const char *delimiter_addr = swoole_strnstr(start_addr, length - offset, delimiter, delimiter_length);
    off_t _offset = offset;

    swoole_trace_log(SW_TRACE_EOF_PROTOCOL,
                     "#[0] count=%d, length=%ld, size=%ld, offset=%jd",
                     count,
                     length,
                     size,
                     (intmax_t) offset);

    while (delimiter_addr) {
        size_t _length = delimiter_addr - start_addr + delimiter_length;
        swoole_trace_log(SW_TRACE_EOF_PROTOCOL, "#[4] count=%d, length=%zu", count, (size_t) (_length + offset));
        if (handler((char *) start_addr - _offset, _length + _offset) == false) {
            return -1;
        }
        offset += _length;
        start_addr = str + offset;
        delimiter_addr = swoole_strnstr(start_addr, length - offset, delimiter, delimiter_length);
        _offset = 0;
    }

    /**
     * not found eof in str
     */
    if (_offset == offset) {
        /**
         * why is offset not equal to length,
         * because the length may contain part of eof and the other part in the next recv
         */
        offset = length - delimiter_length;
    }

    size_t ret = start_addr - str - _offset;
    if (ret > 0 && ret < length) {
        swoole_trace_log(
            SW_TRACE_EOF_PROTOCOL, "#[5] count=%d, remaining_length=%zu", count, (size_t) (length - offset));
    } else if (ret >= length) {
        swoole_trace_log(
            SW_TRACE_EOF_PROTOCOL, "#[3] length=%ld, size=%zu, offset=%jd", length, size, (intmax_t) offset);
    }

    return ret;
}
}  // namespace swoole
