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
  |         Twosee  <twose@qq.com>                                       |
  +----------------------------------------------------------------------+
*/

#pragma once

#include "swoole.h"

#include <bitset>
#include <new>
#ifdef _WIN32
#include <malloc.h>
#endif

//-------------------memory manager-------------------------
namespace swoole {

// Single-thread pool. The pool owns remaining live objects and must outlive its unique_ptr handles.
template <typename T, size_t PageSize = SW_OBJECT_POOL_PAGE_SIZE>
class ObjectPool {
    static_assert(PageSize && (PageSize & (PageSize - 1)) == 0, "PageSize must be a power of two");
    static_assert(std::is_nothrow_destructible<T>::value, "Pooled destructors must not throw");

    // Only free slots store a link. Unused slots need no initialization.
    union Slot {
        T object;
        Slot *next;
        Slot() {}
        ~Slot() {}
    };

    struct Page;
    struct alignas(Slot) PageHeader {
        Page *prev = nullptr;
        Page *next = nullptr;
        Slot *free = nullptr;
        size_t initialized = 0;
        size_t used = 0;
    };
    static_assert(PageSize >= sizeof(PageHeader) + sizeof(Slot), "PageSize must fit at least one object");
    static constexpr size_t slots_per_page = (PageSize - sizeof(PageHeader)) / sizeof(Slot);

    struct Page : PageHeader {
        Slot slots[slots_per_page];

        ~Page() {
            if (this->used == 0) {
                return;
            }
            // Reconstruct occupancy only at teardown, keeping the hot path free of bitmap updates.
            std::bitset<slots_per_page> vacant;
            for (auto *slot = this->free; slot; slot = slot->next) {
                vacant[slot - slots] = true;
            }
            for (size_t i = 0; i < this->initialized; ++i) {
                if (!vacant[i]) {
                    slots[i].object.~T();
                }
            }
        }
    };
    static_assert(sizeof(Page) <= PageSize, "Page exceeds its allocation");

    // A circular list lets us prefer any available page by changing just the head pointer.
    struct PageList {
        Page *head = nullptr;

        void push(Page *page) {
            if (head) {
                page->prev = head->prev;
                page->next = head;
                head->prev->next = page;
                head->prev = page;
            } else {
                page->prev = page->next = page;
            }
            head = page;
        }

        void remove(Page *page) {
            if (page == head) {
                head = page->next == page ? nullptr : page->next;
            }
            page->prev->next = page->next;
            page->next->prev = page->prev;
        }
    };

    PageList available_;
    PageList full_;
    size_t size_ = 0;
    size_t capacity_ = 0;
    size_t empty_pages_ = 0;

    sw_noinline void allocate_page() {
        void *memory;
#ifdef _WIN32
        memory = _aligned_malloc(PageSize, PageSize);
        if (!memory) {
#else
        if (posix_memalign(&memory, PageSize, PageSize) != 0) {
#endif
            throw std::bad_alloc();
        }
        available_.push(::new (memory) Page);
        capacity_ += slots_per_page;
        ++empty_pages_;
    }

    static void free_page(Page *page) noexcept {
        page->~Page();
#ifdef _WIN32
        _aligned_free(page);
#else
        std::free(page);
#endif
    }

    void recycle(Slot *slot) noexcept {
        // Page alignment gives us the owner without storing a pointer in every live object.
        auto *page = reinterpret_cast<Page *>(reinterpret_cast<uintptr_t>(slot) & ~uintptr_t(PageSize - 1));
        slot->next = page->free;
        page->free = slot;
        --size_;
        if (sw_unlikely(page->used == slots_per_page)) {
            full_.remove(page);
            available_.push(page);
        } else {
            // Prefer the slot just returned, even when several pages have free space.
            available_.head = page;
        }
        if (--page->used == 0) {
            // Keep one warm page for repeated bursts, return additional idle pages immediately.
            if (empty_pages_) {
                available_.remove(page);
                capacity_ -= slots_per_page;
                free_page(page);
            } else {
                ++empty_pages_;
            }
        }
    }

    struct Deleter {
        ObjectPool *pool;
        void operator()(T *object) const noexcept {
            pool->destroy(object);
        }
    };

  public:
    ObjectPool() = default;
    ObjectPool(const ObjectPool &) = delete;
    ObjectPool &operator=(const ObjectPool &) = delete;

    ~ObjectPool() {
        for (auto *list : {&available_, &full_}) {
            while (auto *page = list->head) {
                list->remove(page);
                free_page(page);
            }
        }
    }

    template <typename... Args>
    T *create(Args &&...args) {
        if (sw_unlikely(!available_.head)) {
            allocate_page();
        }
        auto *page = available_.head;
        Slot *slot = page->free;
        if (slot) {
            page->free = slot->next;
        } else {
            slot = &page->slots[page->initialized++];
        }
        if (page->used == 0) {
            --empty_pages_;
        }
        // Commit the reservation before calling user code, which may reenter the pool.
        ++size_;
        if (sw_unlikely(++page->used == slots_per_page)) {
            available_.remove(page);
            full_.push(page);
        }
        try {
            return ::new (static_cast<void *>(std::addressof(slot->object))) T(std::forward<Args>(args)...);
        } catch (...) {
            recycle(slot);
            throw;
        }
    }

    template <typename... Args>
    std::unique_ptr<T, Deleter> make_unique(Args &&...args) {
        return {create(std::forward<Args>(args)...), Deleter{this}};
    }

    void destroy(T *object) noexcept {
        object->~T();
        recycle(reinterpret_cast<Slot *>(object));
    }

    void reserve(size_t count) {
        if (count > (SIZE_MAX / PageSize) * slots_per_page) {
            throw std::bad_alloc();
        }
        while (capacity_ < count) {
            allocate_page();
        }
    }

    void shrink_to_fit() noexcept {
        auto *page = available_.head;
        while (page && empty_pages_) {
            auto *next = page->next;
            if (!page->used) {
                available_.remove(page);
                capacity_ -= slots_per_page;
                --empty_pages_;
                free_page(page);
            }
            page = next;
        }
    }

    size_t size() const {
        return size_;
    }

    size_t capacity() const {
        return capacity_;
    }
};

class MemoryPool {
  public:
    MemoryPool(const MemoryPool &) = delete;
    MemoryPool &operator=(const MemoryPool &) = delete;
    virtual ~MemoryPool() = default;
    virtual void *alloc(uint32_t size) = 0;
    virtual void free(void *ptr) = 0;

  protected:
    MemoryPool() {};
};

struct FixedPoolImpl;

class FixedPool final : public MemoryPool {
    FixedPoolImpl *impl;

  public:
    FixedPool(uint32_t slice_num, uint32_t slice_size, bool shared);
    FixedPool(uint32_t slice_size, void *memory, size_t size, bool shared);
    ~FixedPool() override;
    void *alloc(uint32_t size) override;
    void free(void *ptr) override;
    void debug(int max_lines = 100) const;
    uint32_t get_number_of_spare_slice() const;
    uint32_t get_number_of_total_slice() const;
    uint32_t get_slice_size() const;
    static size_t sizeof_struct_slice();
    static size_t sizeof_struct_impl();
};

struct RingBufferImpl;

// RingBuffer, In order for malloc / free
class RingBuffer : public MemoryPool {
    RingBufferImpl *impl;

  public:
    RingBuffer(uint32_t size, bool shared);
    ~RingBuffer() override;
    void *alloc(uint32_t size) override;
    void free(void *ptr) override;
};

struct GlobalMemoryImpl;

// Global memory, the program life cycle only malloc / free one time
class GlobalMemory : public MemoryPool {
  private:
    GlobalMemoryImpl *impl;

  public:
    GlobalMemory(uint32_t page_size, bool shared);
    ~GlobalMemory() override;
    void *alloc(uint32_t size) override;
    void free(void *ptr) override;
    size_t capacity() const;
    size_t get_memory_size() const;
};
}  // namespace swoole

void *sw_shm_malloc(size_t size);
void sw_shm_free(void *ptr);
void *sw_shm_calloc(size_t num, size_t _size);
int sw_shm_protect(void *ptr, int flags);
void *sw_shm_realloc(void *ptr, size_t new_size);
