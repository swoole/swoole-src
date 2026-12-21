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

#pragma once

#include "swoole_hash_map_impl.h"
#include "swoole_memory.h"
#include "swoole_lock.h"
#include "swoole_string.h"

#include <csignal>
#include <memory>
#include <vector>

// #define SW_TABLE_DEBUG   0
#define SW_TABLE_FORCE_UNLOCK_TIME 2000  // milliseconds
#define SW_TABLE_USE_PHP_HASH
#define SW_TABLE_MAX_ROW_SIZE 0x80000000

enum TableFlag {
    SW_TABLE_FLAG_NEW_ROW = 1,
    SW_TABLE_FLAG_CONFLICT = 1u << 1,
};

namespace swoole {
typedef uint32_t TableStringLength;
typedef uint64_t (*HashFunc)(const char *key, size_t len);

struct TableColumn;

struct TableValue {
    const TableColumn *column;
    std::string data;

    TableValue(const TableColumn *_column, const void *value, size_t length);
};

using TableValues = std::vector<TableValue>;

struct TableRow {
    // Zero means unlocked; otherwise this atomic word is the owning process's PID. Publishing
    // ownership together with acquisition lets recovery CAS the exact owner it found abandoned.
    sw_atomic_t lock_;
    /**
     * 1:used, 0:empty
     */
    uint8_t active;
    uint8_t key_len;
    /**
     * next slot
     */
    TableRow *next;
    /**
     * Hash Key
     */
    char key[SW_TABLE_KEY_SIZE];
    char data[0];

    void lock();

    void unlock() {
        sw_spinlock_release(&lock_);
    }

    void clear() {
        // Row contents can be cleared while the bucket is locked. Keep ownership until unlock(),
        // including when the process exits between clearing the row and releasing its lock.
        sw_memset_zero((char *) &active, sizeof(TableRow) - offsetof(TableRow, active));
    }

    void set_value(const TableColumn *col, const void *value, size_t vlen);
    void get_value(const TableColumn *col, double *dval) const;
    void get_value(const TableColumn *col, long *lval) const;
    void get_value(const TableColumn *col, char **strval, TableStringLength *strlen);
};

struct TableIterator {
    size_t row_memory_size_;
    uint32_t absolute_index = 0;
    uint32_t collision_index = 0;
    TableRow *current_;
    Mutex *mutex_;

    explicit TableIterator(size_t row_size);
    ~TableIterator();

    void reset();

    void lock() const {
        mutex_->lock();
    }

    void unlock() const {
        mutex_->unlock();
    }
};

struct TableColumn {
    enum Type {
        TYPE_INT = 1,
        TYPE_FLOAT,
        TYPE_STRING,
    };

    Type type;
    uint32_t size;
    std::string name;
    size_t index;

    TableColumn(const std::string &_name, Type _type, size_t _size);

    void clear(TableRow *row) const;
};

class Table {
    struct IndexedColumn;
    struct ColumnHash {
        size_t operator()(String::Part key) const noexcept;
    };
    struct ColumnEqual {
        bool operator()(String::Part lhs, String::Part rhs) const noexcept;
    };
    using ColumnMap = HashMapImpl<String::Part, std::unique_ptr<IndexedColumn>, ColumnHash, ColumnEqual>;

    ColumnMap *column_map;
    Mutex *mutex;
    size_t size;
    size_t mask;
    size_t item_size;
    size_t memory_size;
    float conflict_proportion;

    /**
     * total rows that in active state(shm)
     */
    sw_atomic_t row_num;

    TableRow **rows;
    FixedPool *pool;

    TableIterator *iterator;
    HashFunc hash_func;
    bool created;

    void *memory;

  public:
    std::vector<TableColumn *> *column_list;

    size_t conflict_count;
    sw_atomic_long_t insert_count;
    sw_atomic_long_t delete_count;
    sw_atomic_long_t update_count;
    uint32_t conflict_max_level;

    Table() = delete;
    ~Table() = delete;

    static Table *make(uint32_t rows_size, float conflict_proportion);
    size_t calc_memory_size() const;
    size_t get_memory_size() const;
    uint32_t get_available_slice_num() const;
    uint32_t get_total_slice_num() const;
    bool create();
    bool add_column(const std::string &name, enum TableColumn::Type type, size_t size);
    TableColumn *get_column(const std::string &key) const;
    TableColumn *get_column(const char *key, size_t keylen) const;
    TableRow *set(const char *key, size_t keylen, TableRow **rowlock, int *out_flags);
    bool set(const char *key, size_t keylen, const TableValues &values, bool *out_of_space = nullptr);
    TableRow *get(const char *key, size_t keylen, TableRow **rowlock) const;
    bool add(const char *key, size_t keylen, const TableValues &values, bool *out_of_space = nullptr);
    bool update(const char *key, size_t keylen, const TableValues &values);
    bool cmpset(const char *key, size_t keylen, const TableValues &expected, const TableValues &values);
    bool cmpdel(const char *key, size_t keylen, const TableValues &expected);
    bool getdel(const char *key, size_t keylen, const TableColumn *column, std::string *data);
    bool exists(const char *key, size_t keylen) const;
    bool del(const char *key, size_t keylen);
    void forward() const;
    // release shared memory
    void destroy();

    bool is_created() const {
        return created;
    }

    bool ready() const {
        return memory != nullptr;
    }

    void set_hash_func(HashFunc _fn) {
        hash_func = _fn;
    }

    size_t get_size() const {
        return size;
    }

    float get_conflict_proportion() const {
        return conflict_proportion;
    }

    size_t get_column_size() const {
        return column_map->size();
    }

    TableRow *get_by_index(uint32_t index) const {
        TableRow *row = rows[index];
        return row->active ? row : nullptr;
    }

    size_t count() const {
        return row_num;
    }

    bool exists(const std::string &key) const {
        return exists(key.c_str(), key.length());
    }

    TableRow *current() const {
        return iterator->current_;
    }

    void rewind() const {
        iterator->lock();
        iterator->reset();
        iterator->unlock();
    }

    void clear_row(TableRow *row) const {
        for (auto &i : *column_list) {
            i->clear(row);
        }
    }

  private:
    class LockedRow;

    TableRow *hash(const char *key, size_t keylen) const {
        uint64_t hashv = hash_func(key, keylen);
        uint64_t index = hashv & mask;
        assert(index < size);
        return rows[index];
    }

    TableRow *append_conflict_row(TableRow *previous, const char *key, size_t keylen, uint32_t conflict_level);

    void free_row(TableRow *tmp) const {
        lock();
        tmp->clear();
        pool->free(tmp);
        unlock();
    }

    TableRow *find_row(
        TableRow *root, const char *key, size_t keylen, TableRow **previous, uint32_t *conflict_level = nullptr) const;
    void delete_row(TableRow *root, TableRow *row, TableRow *previous);
    static void apply_values(TableRow *row, const TableValues &values);
    static bool match_values(const TableRow *row, const TableValues &expected);

    static bool is_valid_key_length(size_t keylen) {
        return keylen > 0 && keylen < SW_TABLE_KEY_SIZE;
    }

    void init_row(TableRow *new_row, const char *key, size_t keylen) {
        sw_memset_zero(reinterpret_cast<char *>(new_row) + offsetof(TableRow, active),
                       sizeof(TableRow) - offsetof(TableRow, active));
        memcpy(new_row->key, key, keylen);
        new_row->key[keylen] = '\0';
        new_row->key_len = static_cast<uint8_t>(keylen);
        new_row->active = 1;
        sw_atomic_fetch_add(&(row_num), 1);
    }

    int lock() const {
        return mutex->lock();
    }

    int unlock() const {
        return mutex->unlock();
    }
};
}  // namespace swoole
