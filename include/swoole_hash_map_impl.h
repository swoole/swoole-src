// Licensed under the Apache License, Version 2.0 (see LICENSE).

#pragma once

#include "swoole.h"

#if SW_USE_FLAT_HASH_MAP
#include "swoole_flat_hash_map.h"
#else
#include <unordered_map>
#endif

namespace swoole {

// Use only the common C++14 operations. Insertion may relocate every entry.
#if SW_USE_FLAT_HASH_MAP
template <class Key, class Value, class Hash = std::hash<Key>, class Equal = std::equal_to<Key>>
using HashMapImpl = FlatHashMap<Key, Value, Hash, Equal>;
#else
template <class Key, class Value, class Hash = std::hash<Key>, class Equal = std::equal_to<Key>>
using HashMapImpl = std::unordered_map<Key, Value, Hash, Equal>;
#endif

}  // namespace swoole
