/*
  +----------------------------------------------------------------------+
  | Swoole                                                               |
  +----------------------------------------------------------------------+
  | This source file is subject to version 2.0 of the Apache license,    |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | http://www.apache.org/licenses/LICENSE-2.0.html                      |
  +----------------------------------------------------------------------+
*/

#pragma once

#include "php_swoole.h"

#ifdef SW_USE_MONGODB

void php_swoole_mongodb_minit(int module_number);
void php_swoole_mongodb_rinit();
void php_swoole_mongodb_rshutdown();
bool php_swoole_mongodb_is_native_available();

#else

static inline bool php_swoole_mongodb_is_native_available() {
    return false;
}

#endif
