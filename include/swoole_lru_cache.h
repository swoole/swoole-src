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

#include <ctime>
#include <functional>
#include <list>
#include <memory>
#include <string>
#include <utility>

namespace swoole {
/**
 * This cache isn't thread safe
 */
template <typename T>
class LRUCache {
    typedef std::pair<time_t, std::shared_ptr<T>> cache_node_t;
    typedef std::list<std::pair<std::string, cache_node_t>> cache_list_t;

    // List nodes own the keys and stay at the same address across splice().
    // The index can relocate these references without copying the strings.
    using Key = std::reference_wrapper<const std::string>;
    cache_list_t cache_list;
    HashMapImpl<Key, typename cache_list_t::iterator, std::hash<std::string>, std::equal_to<std::string>> cache_map;
    size_t cache_capacity;

  public:
    explicit LRUCache(size_t capacity) : cache_capacity(capacity) {}

    LRUCache(const LRUCache &other) : cache_list(other.cache_list), cache_capacity(other.cache_capacity) {
        cache_map.reserve(cache_list.size());
        for (auto it = cache_list.begin(); it != cache_list.end(); ++it) {
            cache_map.emplace(std::cref(it->first), it);
        }
    }

    LRUCache(LRUCache &&) = default;
    LRUCache &operator=(LRUCache &&) = default;

    LRUCache &operator=(const LRUCache &other) {
        return *this = LRUCache(other);
    }

    std::shared_ptr<T> get(const std::string &key) {
        auto iter = cache_map.find(key);
        if (iter == cache_map.end()) {
            return nullptr;
        }

        if (iter->second->second.first < ::time(nullptr) && iter->second->second.first > 0) {
            return nullptr;
        }

        cache_list.splice(cache_list.begin(), cache_list, iter->second);
        return iter->second->second.second;  // iter -> list::iter -> cache_node_t -> value
    }

    void set(const std::string &key, const std::shared_ptr<T> &val, time_t expire = 0) {
        time_t expire_time;

        if (expire <= 0) {
            expire_time = 0;
        } else {
            expire_time = ::time(nullptr) + expire;
        }

        auto iter = cache_map.find(key);
        if (iter != cache_map.end()) {
            iter->second->second.first = expire_time;
            iter->second->second.second = val;
            cache_list.splice(cache_list.begin(), cache_list, iter->second);
            return;
        }

        size_t size = cache_list.size();
        if (size == cache_capacity && size > 0) {
            cache_map.erase(cache_list.back().first);
            cache_list.pop_back();
        }

        cache_list.emplace_front(key, cache_node_t{expire_time, val});
        try {
            cache_map.emplace(std::cref(cache_list.front().first), cache_list.begin());
        } catch (...) {
            cache_list.pop_front();
            throw;
        }
    }

    void del(const std::string &key) {
        auto iter = cache_map.find(key);
        if (iter == cache_map.end()) {
            return;
        }

        auto node = iter->second;
        cache_map.erase(iter);
        cache_list.erase(node);
    }

    void clear() {
        cache_map.clear();
        cache_list.clear();
    }
};
}  // namespace swoole
