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
  | Author: NathanFreeman  <mariasocute@163.com>                         |
  +----------------------------------------------------------------------+
 */

#include "swoole_lock.h"

#ifdef HAVE_IOURING_FUTEX
#include "swoole_iouring.h"
#else
#include "swoole_coroutine_system.h"
using swoole::coroutine::System;
#endif

namespace swoole {
CoroutineLock::CoroutineLock(bool shared) : Lock(COROUTINE_LOCK, shared) {
    if (shared) {
        value = (sw_atomic_t *) sw_mem_pool()->alloc(sizeof(sw_atomic_t));
    } else {
        value = new sw_atomic_t;
    }
    *value = 0;
}

CoroutineLock::~CoroutineLock() {
    free_ptr(value);
    value = nullptr;
}

int CoroutineLock::lock(int operation, int _) {
    if (operation & LOCK_NB) {
        return lock_impl(false);
    } else {
        return lock_impl(true);
    }
}

int CoroutineLock::unlock() {
    Coroutine *current_coroutine = Coroutine::get_current();
    if (current_coroutine == nullptr) {
        swoole_warning("The coroutine lock can only be used in a coroutine environment");
        return SW_ERROR_CO_OUT_OF_COROUTINE;
    }

    if (sw_atomic_load_acquire(value) == 0) {
        return 0;
    }

    if (current_coroutine != static_cast<Coroutine *>(coroutine) || current_coroutine->get_cid() != cid) {
        return EPERM;
    }

    if (--recursion_count > 0) {
        return 0;
    }

    recursion_count = 0;
    cid = 0;
    coroutine = nullptr;
    // Publish protected writes before another process can acquire the shared lock through CAS.
    // A plain volatile store does not provide release ordering on weakly ordered CPUs.
    sw_atomic_store_release(value, 0);

#ifdef HAVE_IOURING_FUTEX
    return Iouring::futex_wakeup((uint32_t *) value) >= 0 ? 0 : errno;
#else
    return 0;
#endif
}

int CoroutineLock::lock_impl(bool blocking) {
    Coroutine *current_coroutine = Coroutine::get_current();
    if (current_coroutine == nullptr) {
        swoole_warning("The coroutine lock can only be used in a coroutine environment");
        return SW_ERROR_CO_OUT_OF_COROUTINE;
    }

    if (current_coroutine == static_cast<Coroutine *>(coroutine) && current_coroutine->get_cid() == cid) {
        recursion_count++;
        return 0;
    }

    int result = 0;
#ifndef HAVE_IOURING_FUTEX
    double second = SW_FILE_LOCK_DEFAULT_SECOND;
#endif

    while (true) {
        if (sw_atomic_cmp_set(value, 0, 1)) {
            break;
        }

        if (!blocking) {
            return EBUSY;
        }

#ifdef HAVE_IOURING_FUTEX
        result = Iouring::futex_wait((uint32_t *) value);
        if (result != 0) {
            return errno;
        }
#else
        if (System::sleep(second) != SW_OK) {
            return SW_ERROR_CO_CANCELED;
        }
        // Limit the maximum waiting time to 0.1 second; otherwise, this exponential time waiting
        // will make it increasingly difficult to acquire the lock.
        second = (second >= SW_FILE_LOCK_MAX_SECOND) ? SW_FILE_LOCK_DEFAULT_SECOND
                                                     : SW_MIN(second * 2, SW_FILE_LOCK_MAX_SECOND);
#endif
    }

    cid = current_coroutine->get_cid();
    coroutine = (void *) current_coroutine;
    recursion_count = 1;
    return result;
}
}  // namespace swoole
