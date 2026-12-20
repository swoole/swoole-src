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

#include "swoole_memory.h"

#include <limits>

namespace swoole {
struct RingBufferItem;
struct RingBufferImpl {
    void *memory;
    bool shared;
    uint8_t status;
    uint32_t size;
    uint32_t alloc_offset;
    uint32_t collect_offset;
    uint32_t alloc_count;
    sw_atomic_t free_count;

    void collect(uint32_t pending);
    RingBufferItem *get_item(uint32_t offset) const;
};

struct RingBufferItem {
	volatile uint16_t lock;
    uint16_t index;
    uint32_t length;
    char data[0];
};

#ifdef SW_RINGBUFFER_DEBUG
static void swRingBuffer_print(swRingBuffer *object, char *prefix);

static void swRingBuffer_print(swRingBuffer *object, char *prefix) {
    printf("%s: size=%d, status=%d, alloc_count=%d, free_count=%d, offset=%d, next_offset=%d\n",
           prefix,
           impl->size,
           impl->status,
           impl->alloc_count,
           impl->free_count,
           impl->alloc_offset,
           impl->collect_offset);
}
#endif

RingBuffer::RingBuffer(uint32_t size, bool shared) {
    if (sw_unlikely(size > std::numeric_limits<uint32_t>::max() - SW_DEFAULT_ALIGNMENT + 1)) {
        throw Exception(SW_ERROR_INVALID_PARAMS);
    }
    size = SW_MEM_ALIGNED_SIZE(size);
    if (sw_unlikely(size <= sizeof(RingBufferImpl) + sizeof(RingBufferItem))) {
        throw Exception(SW_ERROR_INVALID_PARAMS);
    }
    void *mem = (shared == 1) ? sw_shm_malloc(size) : sw_malloc(size);
    if (mem == nullptr) {
        throw std::bad_alloc();
    }

    impl = static_cast<RingBufferImpl *>(mem);
    mem = static_cast<char *>(mem) + sizeof(*impl);
    sw_memset_zero(impl, sizeof(*impl));

    impl->size = size - sizeof(*impl);
    impl->shared = shared;
    impl->memory = mem;

    swoole_debug("memory: ptr=%p", mem);
}

RingBufferItem *RingBufferImpl::get_item(uint32_t offset) const {
    return reinterpret_cast<RingBufferItem *>(static_cast<char *>(memory) + offset);
}

void RingBufferImpl::collect(uint32_t pending) {
    // Reclaim only the contiguous free prefix, preserving concurrent increments to free_count.
    uint32_t collected = 0;
    for (; collected < pending; collected++) {
        const auto *item = get_item(collect_offset);
        if (item->lock != 0) {
            break;
        }
        collect_offset += item->length + sizeof(RingBufferItem);
        if (collect_offset + sizeof(RingBufferItem) > size) {
            collect_offset = 0;
            status = 0;
        }
    }
    if (collected) {
        sw_atomic_fetch_sub(&free_count, collected);
    }
}

void *RingBuffer::alloc(uint32_t size) {
    assert(size > 0);

    RingBufferItem *item;
    uint32_t capacity;

    if (sw_unlikely(size == 0 || size > std::numeric_limits<uint32_t>::max() - SW_DEFAULT_ALIGNMENT + 1)) {
        return nullptr;
    }
    size = SW_MEM_ALIGNED_SIZE(size);
    if (sw_unlikely(size > std::numeric_limits<uint32_t>::max() - sizeof(RingBufferItem))) {
        return nullptr;
    }
    uint32_t alloc_size = size + sizeof(RingBufferItem);

    const uint32_t pending = sw_atomic_load_acquire(&impl->free_count);
    if (pending > 0) {
        impl->collect(pending);
    }

    if (impl->status == 0) {
        if (impl->alloc_offset + alloc_size > (impl->size - sizeof(RingBufferItem))) {
            uint32_t skip_n = impl->size - impl->alloc_offset;
            if (skip_n >= sizeof(RingBufferItem)) {
                item = impl->get_item(impl->alloc_offset);
                item->lock = 0;
                item->length = skip_n - sizeof(RingBufferItem);
                sw_atomic_t *free_count = &impl->free_count;
                sw_atomic_fetch_add(free_count, 1);
            }
            impl->alloc_offset = 0;
            impl->status = 1;
            capacity = impl->collect_offset - impl->alloc_offset;
        } else {
            capacity = impl->size - impl->alloc_offset;
        }
    } else {
        capacity = impl->collect_offset - impl->alloc_offset;
    }

    if (capacity < alloc_size) {
        return nullptr;
    }

    item = impl->get_item(impl->alloc_offset);
    item->lock = 1;
    item->length = size;
    item->index = impl->alloc_count;

    impl->alloc_offset += alloc_size;
    impl->alloc_count++;

    swoole_debug("alloc: ptr=%p", (void *) (item->data - (char *) impl->memory));

    return item->data;
}

void RingBuffer::free(void *ptr) {
    auto *item = reinterpret_cast<RingBufferItem *>(static_cast<char *>(ptr) - sizeof(RingBufferItem));

    assert(ptr >= impl->memory);
    assert(static_cast<char *>(ptr) <= static_cast<char *>(impl->memory) + impl->size);
    assert(item->lock == 1);

    if (!sw_atomic_cmp_set(&item->lock, 1, 0)) {
        swoole_debug("invalid free: index=%d, ptr=%p", item->index, (void *) (item->data - (char *) impl->memory));
        return;
    }

    swoole_debug("free: ptr=%p", (void *) (item->data - (char *) impl->memory));

    sw_atomic_fetch_add(&impl->free_count, 1);
}

RingBuffer::~RingBuffer() {
    if (impl->shared) {
        sw_shm_free(impl);
    } else {
        sw_free(impl);
    }
}

}  // namespace swoole
