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

#include <deque>
#ifndef _WIN32
#include <sys/uio.h>
#endif

namespace swoole {

struct BufferChunk {
    enum Type {
        TYPE_DATA,
        TYPE_SENDFILE,
        TYPE_CLOSE,
    };

    Type type;
    uint32_t length = 0;
    uint32_t offset = 0;
    uint32_t size = 0;
    union {
        char *str;
        void *ptr;
        uint32_t u32;
        uint64_t u64;
    } value{};

    BufferChunk(Type type, uint32_t size);
    ~BufferChunk();
    BufferChunk(const BufferChunk &) = delete;
    BufferChunk &operator=(const BufferChunk &) = delete;

    void (*destroy)(BufferChunk *chunk) = nullptr;
};

class Buffer {
    friend class Reactor;
    friend class Server;

    // 0: don't use chunk
    uint32_t chunk_size;
    uint32_t total_length = 0;
    std::deque<BufferChunk *> queue_;

    BufferChunk *get_append_chunk(uint32_t remaining, bool stream);
    void append_data(const char *data, uint32_t size, bool stream);
    void append_iov(const struct iovec *iov, size_t iovcnt, off_t offset, bool stream);

  public:
    explicit Buffer(uint32_t _chunk_size);
    ~Buffer();
    Buffer(const Buffer &) = delete;
    Buffer &operator=(const Buffer &) = delete;

    BufferChunk *alloc(BufferChunk::Type type, uint32_t size);

    BufferChunk *front() const {
        return queue_.front();
    }

    void pop();
    void append(const char *data, uint32_t size);
    void append(const struct iovec *iov, size_t iovcnt, off_t offset);

    // Borrow consecutive data spans without crossing a sendfile/close boundary. The owner
    // must not mutate the queue until the write using these descriptors has returned.
    size_t peek_iov(struct iovec *iov, size_t max_count, size_t max_bytes) const;

    uint32_t length() const {
        return total_length;
    }

    size_t count() const {
        return queue_.size();
    }

    bool empty() const {
        return queue_.empty();
    }

    static bool empty(const Buffer *buffer) {
        return buffer == nullptr || buffer->queue_.empty();
    }
};

}  // namespace swoole
