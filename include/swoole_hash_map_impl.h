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
template <class Key, class Value>
using HashMapImpl = FlatHashMap<Key, Value>;
#else
template <class Key, class Value>
using HashMapImpl = std::unordered_map<Key, Value>;
#endif

}  // namespace swoole
