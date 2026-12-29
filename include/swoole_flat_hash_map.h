// Copyright 2018 The Abseil Authors.
// Copyright 2025 The Abseil Authors.
//
// Licensed under the Apache License, Version 2.0 (see LICENSE).
// https://www.apache.org/licenses/LICENSE-2.0
//
// Modified for Swoole from abseil-cpp 0421b82f (flat_hash_map, raw_hash_set,
// hashtable_control_bytes and hash/internal/hash). This C++14 implementation
// keeps the Swiss table algorithms without the Abseil runtime or policy layer.

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iterator>
#include <new>
#include <tuple>
#include <type_traits>
#include <utility>

#ifdef _MSC_VER
#include <intrin.h>
#endif

#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#define SW_FLAT_MAP_SSE2
#elif defined(__ARM_NEON) && !defined(__ARM_BIG_ENDIAN)
#include <arm_neon.h>
#define SW_FLAT_MAP_NEON
#endif

namespace swoole {
namespace swiss {

constexpr int8_t empty = -128;
constexpr int8_t deleted = -2;
constexpr int8_t sentinel = -1;

inline unsigned first_bit(uint32_t mask) {
#ifdef _MSC_VER
    unsigned long bit;
    _BitScanForward(&bit, mask);
    return bit;
#else
    return __builtin_ctz(mask);
#endif
}

inline unsigned last_bit(uint32_t mask) {
#ifdef _MSC_VER
    unsigned long bit;
    _BitScanReverse(&bit, mask);
    return bit;
#else
    return 31 - __builtin_clz(mask);
#endif
}

// One bit per slot, in memory order. Only empty and deleted slots are available.
// The sentinel must stop iteration even when a load crosses the end of the table.
class Group {
#ifdef SW_FLAT_MAP_SSE2
    __m128i bytes;

  public:
    static constexpr size_t width = 16;

    explicit Group(const int8_t *ctrl) : bytes(_mm_loadu_si128(reinterpret_cast<const __m128i *>(ctrl))) {}

    uint32_t match(int8_t h2) const {
        return _mm_movemask_epi8(_mm_cmpeq_epi8(bytes, _mm_set1_epi8(h2)));
    }

    uint32_t empties() const {
        return match(empty);
    }

    uint32_t available() const {
        // Empty and deleted have their high bit set and their low bit clear.
        return _mm_movemask_epi8(_mm_andnot_si128(_mm_slli_epi16(bytes, 7), bytes));
    }

    void convert(int8_t *dst) const {
        auto signs = _mm_and_si128(bytes, _mm_set1_epi8(empty));
        _mm_storeu_si128(reinterpret_cast<__m128i *>(dst), _mm_subs_epi8(signs, _mm_set1_epi8(2)));
    }
#else
    uint64_t bytes;
    static constexpr uint64_t high_bits = 0x8080808080808080ULL;

    static uint32_t mask(uint64_t bits) {
        return static_cast<uint32_t>(((bits & high_bits) >> 7) * 0x0102040810204080ULL >> 56);
    }

  public:
    static constexpr size_t width = 8;

    explicit Group(const int8_t *ctrl) {
        std::memcpy(&bytes, ctrl, sizeof(bytes));
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        bytes = __builtin_bswap64(bytes);
#endif
    }

    uint32_t match(int8_t h2) const {
#ifdef SW_FLAT_MAP_NEON
        auto matches = vceq_u8(vcreate_u8(bytes), vdup_n_u8(h2));
        return mask(vget_lane_u64(vreinterpret_u64_u8(matches), 0));
#else
        // A borrow can flag an adjacent full slot. Key equality filters it out.
        constexpr uint64_t ones = 0x0101010101010101ULL;
        uint64_t x = bytes ^ (ones * h2);
        return mask((x - ones) & ~x);
#endif
    }

    uint32_t empties() const {
        return mask(bytes & ~(bytes << 6));
    }

    uint32_t available() const {
        return mask(bytes & ~(bytes << 7));
    }

    void convert(int8_t *dst) const {
        uint64_t signs = bytes & high_bits;
        uint64_t result = (~signs + (signs >> 7)) & 0xfefefefefefefefeULL;
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        result = __builtin_bswap64(result);
#endif
        std::memcpy(dst, &result, sizeof(result));
    }
#endif
};

inline size_t multiply_high(size_t a, size_t b) {
#if SIZE_MAX == UINT32_MAX
    return (static_cast<uint64_t>(a) * b) >> 32;
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    return __umulh(a, b);
#elif defined(__SIZEOF_INT128__)
    return static_cast<size_t>((static_cast<__uint128_t>(a) * b) >> 64);
#else
    const uint64_t lo = static_cast<uint32_t>(a), hi = a >> 32;
    const uint64_t x = static_cast<uint32_t>(b), y = b >> 32;
    const uint64_t mid = hi * x + ((lo * x) >> 32);
    return hi * y + (mid >> 32) + ((lo * y + static_cast<uint32_t>(mid)) >> 32);
#endif
}

// Mix even identity hashes (notably consecutive integer IDs). The allocation
// supplies a per-table seed. Low seven bits are H2, high product selects H1.
inline size_t mix(size_t hash, const int8_t *ctrl) {
    constexpr size_t multiplier = static_cast<size_t>(0x79d5f9e0de1e8cf5ULL);
    size_t x = hash ^ reinterpret_cast<uintptr_t>(ctrl);
    return (x * multiplier) ^ multiply_high(x, multiplier);
}

struct Probe {
    size_t positions;
    size_t offset;
    size_t step = Group::width;

    Probe(size_t capacity, size_t hash)
        : positions(capacity + 1), offset(capacity < Group::width ? 0 : multiply_high(hash, positions)) {}

    size_t index(size_t lane) const {
        size_t i = offset + lane;
        return i < positions ? i : i - positions;
    }

    // Triangular probing, then reverse linear probing to cover every group
    // even when the number of groups is not a power of two.
    void next() {
        offset = index(step);
        if (step + Group::width < positions) {
            step += Group::width;
        }
    }
};

inline size_t growth_limit(size_t capacity) {
    if (capacity < 4 * Group::width) {
        return capacity - (capacity >= Group::width / 2);
    }
    return capacity - capacity / 8;
}

inline size_t align_capacity(size_t n) {
    return n < Group::width ? n : n | (Group::width - 1);
}

inline size_t next_capacity(size_t capacity) {
    // Double small tables. Beyond 511 slots, grow by 25% to limit peak memory.
    size_t delta = capacity < 511 ? capacity + 1 : (capacity + 1) / 4;
    return align_capacity(capacity + delta);
}

inline size_t reserved_capacity(size_t n) {
    if (n < Group::width - 1) {
        return n + (n >= Group::width / 2);
    }
    size_t cap = Group::width - 1;
    while (growth_limit(cap) < n) {
        cap = 2 * cap + 1;
    }
    // Leave some headroom without rounding a large reservation up to twice its size.
    size_t target = n + 1;
    target = align_capacity(target + target / 8 + target / 16);
    return target < cap ? target : cap;
}

}  // namespace swiss

// Insertion can relocate all entries. Do not keep iterators or references
// across insertions. Erase invalidates only the erased entry.
template <class Key, class T, class Hash = std::hash<Key>, class Equal = std::equal_to<Key>>
class FlatHashMap {
  public:
    using key_type = Key;
    using mapped_type = T;
    using value_type = std::pair<const Key, T>;
    using size_type = size_t;
    using hasher = Hash;
    using key_equal = Equal;

  private:
    using Group = swiss::Group;
    static constexpr size_t width = Group::width;
    static constexpr bool safe_move = std::is_nothrow_move_constructible<value_type>::value;
    static constexpr bool safe_hash = noexcept(std::declval<const Hash &>()(std::declval<const Key &>()));
    static constexpr bool inline_slot = sizeof(value_type) <= 2 * sizeof(void *) && safe_move;
    static_assert(alignof(value_type) <= alignof(std::max_align_t), "C++14 requires normally aligned slots");

    Hash hash_;
    Equal equal_;
    size_t size_ = 0;
    size_t capacity_ = inline_slot ? 1 : 0;
    size_t growth_left_ = 0;
    int8_t *ctrl_ = nullptr;
    alignas(inline_slot ? alignof(value_type) : 1) unsigned char small_[inline_slot ? sizeof(value_type) : 1];

    static size_t slot_offset(size_t capacity) {
        constexpr size_t mask = alignof(value_type) - 1;
        return (capacity + width + mask) & ~mask;
    }

    value_type *slot(size_t i) {
        if (inline_slot && !ctrl_) {
            return reinterpret_cast<value_type *>(small_);
        }
        return reinterpret_cast<value_type *>(ctrl_ + slot_offset(capacity_) + i * sizeof(value_type));
    }

    const value_type *slot(size_t i) const {
        return const_cast<FlatHashMap *>(this)->slot(i);
    }

    static void check_capacity(size_t n) {
        if (n > (SIZE_MAX - width - alignof(value_type)) / (sizeof(value_type) + 1)) {
            throw std::bad_array_new_length();
        }
    }

    // A single allocation holds control bytes, sentinel, width-1 clones and aligned slots.
    void allocate(size_t capacity) {
        check_capacity(capacity);
        ctrl_ = static_cast<int8_t *>(::operator new(slot_offset(capacity) + capacity * sizeof(value_type)));
        capacity_ = capacity;
        reset_control();
    }

    void reset_control() {
        std::memset(ctrl_, swiss::empty, capacity_ + width);
        ctrl_[capacity_] = swiss::sentinel;
        growth_left_ = swiss::growth_limit(capacity_);
    }

    void set_control(size_t i, int8_t value) {
        ctrl_[i] = value;
        if (i < width - 1) {
            ctrl_[capacity_ + 1 + i] = value;
        }
    }

    size_t skip_empty(size_t i) const {
        if (!ctrl_) {
            return i;
        }
        while (i < capacity_ && ctrl_[i] < 0) {
            i += swiss::first_bit(~Group(ctrl_ + i).available());
        }
        return i;
    }

    template <bool IsConst>
    class Iterator {
        using Map = typename std::conditional<IsConst, const FlatHashMap, FlatHashMap>::type;
        Map *map_ = nullptr;
        size_t index_ = 0;

        friend class FlatHashMap;
        friend class Iterator<true>;
        Iterator(Map *map, size_t index) : map_(map), index_(index) {}

      public:
        using iterator_category = std::forward_iterator_tag;
        using difference_type = std::ptrdiff_t;
        using value_type = typename FlatHashMap::value_type;
        using pointer = typename std::conditional<IsConst, const value_type *, value_type *>::type;
        using reference = typename std::conditional<IsConst, const value_type &, value_type &>::type;

        Iterator() = default;
        template <bool B = IsConst, typename std::enable_if<B, int>::type = 0>
        Iterator(const Iterator<false> &other) : map_(other.map_), index_(other.index_) {}

        pointer operator->() const {
            return map_->slot(index_);
        }
        reference operator*() const {
            return *operator->();
        }
        Iterator &operator++() {
            index_ = map_->skip_empty(index_ + 1);
            return *this;
        }
        Iterator operator++(int) {
            auto old = *this;
            ++*this;
            return old;
        }
        template <bool Other>
        bool operator==(const Iterator<Other> &other) const {
            return map_ == other.map_ && index_ == other.index_;
        }
        template <bool Other>
        bool operator!=(const Iterator<Other> &other) const {
            return !(*this == other);
        }
    };

  public:
    using iterator = Iterator<false>;
    using const_iterator = Iterator<true>;

  private:
    size_t hash_key(const Key &key) const noexcept(safe_hash) {
        return swiss::mix(hash_(key), ctrl_);
    }

    // Remember the first vacancy, but keep searching past tombstones for a duplicate.
    // A single group starts at zero, so its padding is never a candidate for insertion.
    template <bool Insert>
    size_t locate(const Key &key, size_t hash) const {
        size_t vacant = capacity_;
        swiss::Probe probe(capacity_, hash);
        for (;;) {
            Group group(ctrl_ + probe.offset);
            for (uint32_t bits = group.match(hash & 0x7f); bits; bits &= bits - 1) {
                size_t i = probe.index(swiss::first_bit(bits));
                if (equal_(slot(i)->first, key)) {
                    return i;
                }
            }
            if (Insert && vacant == capacity_) {
                uint32_t bits = group.available();
                if (bits) {
                    size_t lane = swiss::first_bit(bits);
                    if (lane < capacity_) {
                        vacant = probe.index(lane);
                    }
                }
            }
            if (group.empties() || capacity_ < width) {
                return vacant;
            }
            probe.next();
        }
    }

    size_t find_index(const Key &key) const {
        if (!ctrl_) {
            return size_ && equal_(slot(0)->first, key) ? 0 : capacity_;
        }
        return locate<false>(key, hash_key(key));
    }

    size_t first_free(size_t hash) const {
        swiss::Probe probe(capacity_, hash);
        for (;;) {
            uint32_t bits = Group(ctrl_ + probe.offset).available();
            if (bits) {
                return probe.index(swiss::first_bit(bits));
            }
            probe.next();
        }
    }

    // Erasing can expose an empty byte only if no width-byte window spanning
    // the slot could have been full. Otherwise a later probe may still need it.
    bool was_never_full(size_t i) const {
        if (capacity_ < width) {
            return true;
        }
        size_t before = (i < width ? capacity_ + 1 + i : i) - width;
        uint32_t left = Group(ctrl_ + before).empties();
        uint32_t right = Group(ctrl_ + i).empties();
        return left && right && swiss::first_bit(right) <= swiss::last_bit(left);
    }

    static void transfer(value_type *dst, value_type *src) {
        new (dst) value_type(std::move(*src));
        src->~value_type();
    }

    // Deleted now means "live, pending relocation". Each pass places one
    // entry permanently, including when we have to displace a pending entry.
    void drop_deletes() noexcept {
        for (size_t i = 0; i < capacity_; i += width) {
            Group(ctrl_ + i).convert(ctrl_ + i);
        }
        ctrl_[capacity_] = swiss::sentinel;
        std::memcpy(ctrl_ + capacity_ + 1, ctrl_, width - 1);
        size_t scratch = capacity_;
        for (size_t i = 0; i < capacity_; i++) {
            while (ctrl_[i] == swiss::deleted) {
                size_t hash = hash_key(slot(i)->first);
                size_t dst = first_free(hash);
                size_t start = swiss::multiply_high(hash, capacity_ + 1);
                size_t distance = (i < start ? i + capacity_ + 1 : i) - start;
                if (dst == i || distance < width) {
                    set_control(i, hash & 0x7f);
                } else if (ctrl_[dst] == swiss::empty) {
                    transfer(slot(dst), slot(i));
                    set_control(dst, hash & 0x7f);
                    set_control(i, swiss::empty);
                    scratch = i;
                } else {
                    // Borrow an unused slot to avoid allocating a large temporary on the stack.
                    if (scratch == capacity_) {
                        scratch = 0;
                        while (ctrl_[scratch] != swiss::empty) {
                            ++scratch;
                        }
                    }
                    transfer(slot(scratch), slot(dst));
                    transfer(slot(dst), slot(i));
                    transfer(slot(i), slot(scratch));
                    set_control(dst, hash & 0x7f);
                }
            }
        }
        growth_left_ = swiss::growth_limit(capacity_) - size_;
    }

    void take_storage(FlatHashMap &other) {
        if (!other.ctrl_ && other.size_) {
            transfer(slot(0), other.slot(0));
        }
        ctrl_ = std::exchange(other.ctrl_, nullptr);
        size_ = std::exchange(other.size_, 0);
        capacity_ = std::exchange(other.capacity_, inline_slot ? 1 : 0);
        growth_left_ = std::exchange(other.growth_left_, 0);
    }

    void destroy_entries() {
        if (size_ && !std::is_trivially_destructible<value_type>::value) {
            for (auto &entry : *this) {
                entry.~value_type();
            }
        }
        size_ = 0;
    }

    void release() {
        destroy_entries();
        ::operator delete(ctrl_);
        ctrl_ = nullptr;
        capacity_ = inline_slot ? 1 : 0;
        growth_left_ = 0;
    }

    void mark_inserted(size_t i, size_t hash) {
        if (ctrl_) {
            growth_left_ -= ctrl_[i] == swiss::empty;
            set_control(i, hash & 0x7f);
        }
        ++size_;
    }

    void rebuild(size_t capacity) {
        FlatHashMap next(0, hash_, equal_);
        if (capacity > next.capacity_) {
            next.allocate(capacity);
        }
        for (auto &entry : *this) {
            size_t hash = next.ctrl_ ? next.hash_key(entry.first) : 0;
            size_t i = next.ctrl_ ? next.first_free(hash) : 0;
            new (next.slot(i)) value_type(std::move_if_noexcept(entry));
            next.mark_inserted(i, hash);
        }
        release();
        take_storage(next);
    }

    void make_room() {
        // Reclaim tombstones at <= 25/32 occupancy. Fallible moves or hashes
        // need a separate array so an exception cannot strand pending slots.
        size_t threshold = (capacity_ / 32) * 25 + (capacity_ % 32) * 25 / 32;
        if (capacity_ < width || size_ > threshold) {
            rebuild(swiss::next_capacity(capacity_));
        } else if (safe_move && safe_hash) {
            drop_deletes();
        } else {
            rebuild(capacity_);
        }
    }

    template <class K, class... Args>
    std::pair<iterator, bool> insert_key(K &&key, Args &&...args) {
        size_t hash = 0;
        size_t i = 0;
        if (ctrl_) {
            hash = hash_key(key);
            i = locate<true>(key, hash);
            if (i < capacity_ && ctrl_[i] >= 0) {
                return {iterator(this, i), false};
            }
            if (!growth_left_ && i < capacity_ && ctrl_[i] == swiss::empty) {
                i = capacity_;
            }
        } else if (size_ && equal_(slot(0)->first, key)) {
            return {iterator(this, i), false};
        } else {
            i = size_;
        }
        if (i == capacity_) {
            // Arguments may refer to entries in this table. Materialize before relocation.
            value_type pending(std::piecewise_construct,
                               std::forward_as_tuple(std::forward<K>(key)),
                               std::forward_as_tuple(std::forward<Args>(args)...));
            make_room();
            hash = hash_key(pending.first);
            i = first_free(hash);
            new (slot(i)) value_type(std::move_if_noexcept(pending));
        } else {
            new (slot(i)) value_type(std::piecewise_construct,
                                     std::forward_as_tuple(std::forward<K>(key)),
                                     std::forward_as_tuple(std::forward<Args>(args)...));
        }
        mark_inserted(i, hash);
        return {iterator(this, i), true};
    }

  public:
    explicit FlatHashMap(size_t n = 0, const Hash &hash = Hash(), const Equal &equal = Equal())
        : hash_(hash), equal_(equal) {
        if (n > capacity_) {
            check_capacity(n);
            allocate(swiss::reserved_capacity(n));
        }
    }

    FlatHashMap(const FlatHashMap &other) : FlatHashMap(other.size_, other.hash_, other.equal_) {
        for (const auto &entry : other) {
            insert(entry);
        }
    }

    FlatHashMap(FlatHashMap &&other) : hash_(std::move(other.hash_)), equal_(std::move(other.equal_)) {
        take_storage(other);
    }

    FlatHashMap &operator=(FlatHashMap other) {
        release();
        hash_ = std::move(other.hash_);
        equal_ = std::move(other.equal_);
        take_storage(other);
        return *this;
    }

    ~FlatHashMap() {
        release();
    }

    size_t size() const {
        return size_;
    }
    size_t capacity() const {
        return capacity_;
    }
    bool empty() const {
        return size_ == 0;
    }

    iterator begin() {
        return iterator(this, empty() ? capacity_ : skip_empty(0));
    }
    const_iterator begin() const {
        return const_iterator(this, empty() ? capacity_ : skip_empty(0));
    }
    iterator end() {
        return iterator(this, capacity_);
    }
    const_iterator end() const {
        return const_iterator(this, capacity_);
    }
    iterator find(const Key &key) {
        return iterator(this, find_index(key));
    }
    const_iterator find(const Key &key) const {
        return const_iterator(this, find_index(key));
    }
    bool contains(const Key &key) const {
        return find_index(key) != capacity_;
    }
    size_t count(const Key &key) const {
        return contains(key);
    }

    template <class... Args>
    std::pair<iterator, bool> try_emplace(const Key &key, Args &&...args) {
        return insert_key(key, std::forward<Args>(args)...);
    }

    template <class... Args>
    std::pair<iterator, bool> try_emplace(Key &&key, Args &&...args) {
        return insert_key(std::move(key), std::forward<Args>(args)...);
    }

    template <class K, class... Args>
    std::pair<iterator, bool> emplace(K &&key, Args &&...args) {
        return try_emplace(std::forward<K>(key), std::forward<Args>(args)...);
    }

    std::pair<iterator, bool> insert(const value_type &entry) {
        return try_emplace(entry.first, entry.second);
    }
    std::pair<iterator, bool> insert(value_type &&entry) {
        return try_emplace(entry.first, std::move(entry.second));
    }
    T &operator[](const Key &key) {
        return try_emplace(key).first->second;
    }
    T &operator[](Key &&key) {
        return try_emplace(std::move(key)).first->second;
    }

    void erase(const_iterator pos) {
        size_t i = pos.index_;
        slot(i)->~value_type();
        --size_;
        if (ctrl_) {
            bool reusable = was_never_full(i);
            set_control(i, reusable ? swiss::empty : swiss::deleted);
            growth_left_ += reusable;
        }
    }

    size_t erase(const Key &key) {
        auto it = find(key);
        if (it == end()) {
            return 0;
        }
        erase(it);
        return 1;
    }

    void clear() {
        destroy_entries();
        if (ctrl_) {
            reset_control();
        }
    }

    void reserve(size_t n) {
        if (n <= size_ + growth_left_ || (!ctrl_ && n <= capacity_)) {
            return;
        }
        check_capacity(n);
        size_t cap = swiss::reserved_capacity(n);
        rebuild(cap > capacity_ ? cap : capacity_);
    }

    void rehash(size_t n) {
        if (n && n <= capacity_) {
            return;
        }
        check_capacity(n);
        size_t cap = swiss::reserved_capacity(size_);
        rebuild(n > cap ? swiss::align_capacity(n) : cap);
    }
};

}  // namespace swoole

#undef SW_FLAT_MAP_SSE2
#undef SW_FLAT_MAP_NEON
