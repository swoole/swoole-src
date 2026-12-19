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

#include "php_swoole_cxx.h"
#include "php_swoole_coroutine.h"
#include "php_swoole_mongodb.h"

#ifdef SW_USE_MONGODB

#include "php_mongodb_runtime.h"
#include "swoole_coroutine_channel.h"
#include "swoole_coroutine_system.h"

#include <atomic>
#include <memory>
#include <string>
#include <unordered_map>

#ifndef _WIN32
#include <dlfcn.h>
#endif

using swoole::AsyncEvent;
using swoole::AsyncRequest;
using swoole::Coroutine;
using swoole::coroutine::ChannelBase;
using swoole::coroutine::ChannelImpl;
using swoole::coroutine::System;

namespace {

// Reentrant mutex keyed by a single libmongoc client; a capacity-1 Channel suspends waiters.
struct MongodbLock {
    ChannelImpl<uint8_t> channel{1};
    Coroutine *owner = nullptr;
    size_t depth = 0;
    bool retired = false;
    size_t handoffs = 0;
};

struct MongodbRuntimeState {
    std::unordered_map<std::string, std::unique_ptr<MongodbLock>> locks;
    pid_t pid = 0;
    bool registered = false;
};

// Request state is per OS thread; ZTS threads must not share the same lock table.
thread_local MongodbRuntimeState *mongodb_state = nullptr;

std::atomic<php_mongodb_register_runtime_t> mongodb_register{nullptr};

php_mongodb_register_runtime_t resolve_mongodb_runtime() {
    auto fn = mongodb_register.load(std::memory_order_acquire);
    if (fn) {
        return fn;
    }
    // Retry at RINIT so extension load order does not hide a later-registered mongodb module.
    auto *mongodb = static_cast<zend_module_entry *>(
        zend_hash_str_find_ptr(&module_registry, ZEND_STRL("mongodb")));
    if (!mongodb) {
        return nullptr;
    }
    if (mongodb->handle) {
        fn = reinterpret_cast<php_mongodb_register_runtime_t>(
            DL_FETCH_SYMBOL(mongodb->handle, "php_mongodb_register_runtime"));
    } else {
        // Support statically linked mongodb extension builds where module->handle is NULL.
#ifdef _WIN32
        fn = reinterpret_cast<php_mongodb_register_runtime_t>(
            GetProcAddress(GetModuleHandle(nullptr), "php_mongodb_register_runtime"));
#else
        fn = reinterpret_cast<php_mongodb_register_runtime_t>(
            dlsym(RTLD_DEFAULT, "php_mongodb_register_runtime"));
#endif
    }
    if (fn) {
        mongodb_register.store(fn, std::memory_order_release);
    }
    return fn;
}

bool mongodb_runtime_active() {
    auto *state = mongodb_state;
    if (!state || !state->registered) {
        return false;
    }
    // Native threads such as the topology monitor have no PHP coroutine context and must keep native waits.
    if (!Coroutine::get_current()) {
        return false;
    }
    return swoole::PHPCoroutine::is_hook_enabled(swoole::PHPCoroutine::HOOK_MONGODB);
}

void mongodb_check_process(MongodbRuntimeState *state) {
    if (state->pid == getpid()) {
        return;
    }
    // A forked child must not schedule inherited parent coroutine pointers; keep only locks created in the child.
    for (auto &entry : state->locks) {
        entry.second->channel.abandon_waiters();
    }
    state->locks.clear();
    state->pid = getpid();
}

MongodbLock *mongodb_find_lock(MongodbRuntimeState *state, const void *key, size_t length) {
    auto it = state->locks.find(std::string(static_cast<const char *>(key), length));
    return it == state->locks.end() ? nullptr : it->second.get();
}

void mongodb_maybe_erase_lock(MongodbRuntimeState *state, const void *key, size_t length, MongodbLock *lock) {
    if (lock->owner == nullptr && lock->retired && lock->handoffs == 0 && lock->channel.producer_num() == 0) {
        // The next owner resumed by pop may insert new keys and rehash, so erase by key again.
        state->locks.erase(std::string(static_cast<const char *>(key), length));
    }
}

bool mongodb_runtime_acquire(const void *key, size_t length) {
    auto *state = mongodb_state;
    auto *co = Coroutine::get_current();
    if (!state || !state->registered || !co) {
        errno = ESHUTDOWN;
        return false;
    }
    mongodb_check_process(state);

    std::string map_key(static_cast<const char *>(key), length);
    auto it = state->locks.find(map_key);
    MongodbLock *lock;
    if (it == state->locks.end()) {
        auto new_lock = std::make_unique<MongodbLock>();
        lock = new_lock.get();
        state->locks.emplace(std::move(map_key), std::move(new_lock));
    } else {
        lock = it->second.get();
    }

    if (lock->owner == co) {
        lock->depth++;
        return true;
    }
    uint8_t token = 0;
    if (!lock->channel.push(token, -1)) {
        errno = lock->channel.get_error() == ChannelBase::ERROR_CANCELED ? ECANCELED : ESHUTDOWN;
        return false;
    }
    // push() may be cancelled; only the coroutine that acquired the token becomes the owner.
    lock->owner = co;
    lock->depth = 1;
    return true;
}

void mongodb_runtime_release(const void *key, size_t length) {
    auto *state = mongodb_state;
    auto *co = Coroutine::get_current();
    if (!state || !state->registered || !co) {
        return;
    }
    mongodb_check_process(state);
    MongodbLock *lock = mongodb_find_lock(state, key, length);
    if (!lock || lock->owner != co) {
        return;
    }
    if (--lock->depth == 0) {
        // Clear the owner before pop: pop immediately resumes the next waiter, which sets the new owner.
        lock->owner = nullptr;
        lock->handoffs++;
        uint8_t token;
        (void) lock->channel.pop(&token, 0);
        lock->handoffs--;
        mongodb_maybe_erase_lock(state, key, length, lock);
    }
}

void mongodb_runtime_forget(const void *key, size_t length) {
    auto *state = mongodb_state;
    if (!state || !state->registered) {
        return;
    }
    mongodb_check_process(state);
    MongodbLock *lock = mongodb_find_lock(state, key, length);
    if (!lock) {
        return;
    }
    lock->retired = true;
    mongodb_maybe_erase_lock(state, key, length, lock);
}

int mongodb_runtime_poll(php_mongodb_pollfd_t *fds, size_t count, int timeout_ms) {
    int saved_errno = errno;
#ifdef _WIN32
    int saved_socket_error = WSAGetLastError();
#endif
    int ret = -1;
    if (EG(exception) == nullptr) {
        ret = swoole_coroutine_poll(reinterpret_cast<struct pollfd *>(fds), static_cast<nfds_t>(count), timeout_ms);
    }
    if (EG(exception) != nullptr) {
        // A forced resume may look like a normal poll result; fail the wait so libmongoc unwinds native I/O.
#ifdef _WIN32
        errno = WSAECONNABORTED;
        WSASetLastError(errno);
#else
        errno = ECANCELED;
#endif
        return -1;
    }
    if (ret >= 0) {
        errno = saved_errno;
#ifdef _WIN32
        WSASetLastError(saved_socket_error);
#endif
    }
#ifdef _WIN32
    else {
        int error = errno ? errno : static_cast<int>(WSAGetLastError());
        if (error == ECANCELED) {
            error = WSAECONNABORTED;
        }
        errno = error;
        WSASetLastError(error);
    }
#endif
    return ret;
}

void mongodb_runtime_sleep(int64_t usec) {
    int saved_errno = errno;
    if (usec > 0 && EG(exception) == nullptr) {
        System::sleep(static_cast<double>(usec) / 1000000.0);
    }
    errno = saved_errno;
}

// work runs function on an AIO thread without Zend; cleanup is triggered by destruction of the
// request shared by waiter and worker, so it runs exactly once across completion, cancellation, or dispatch failure.
struct MongodbWorkRequest : AsyncRequest {
    void (*function)(void *) = nullptr;
    void (*cleanup)(void *) = nullptr;
    void *data = nullptr;
    bool completed = false;

    ~MongodbWorkRequest() override {
        if (cleanup) {
            cleanup(data);
        }
    }
};

void mongodb_work_handler(AsyncEvent *event) {
    auto *request = static_cast<MongodbWorkRequest *>(event->data.get());
    request->function(request->data);
}

void mongodb_work_callback(AsyncEvent *event) {
    if (event->is_canceled()) {
        return;
    }
    auto *request = static_cast<MongodbWorkRequest *>(event->data.get());
    request->completed = true;
    auto *co = static_cast<Coroutine *>(event->object);
    co->resume();
}

bool mongodb_runtime_work(void (*function)(void *), void (*cleanup)(void *), void *data) {
    auto request = std::make_shared<MongodbWorkRequest>();
    request->function = function;
    request->cleanup = cleanup;
    request->data = data;

    auto *co = Coroutine::get_current();
    if (!co || EG(exception) != nullptr) {
        // Destroying request invokes cleanup(data) once, upholding the ABI contract.
        return false;
    }

    AsyncEvent event;
    event.object = co;
    event.handler = mongodb_work_handler;
    event.callback = mongodb_work_callback;
    event.data = request;

    AsyncEvent *dispatched = swoole::async::dispatch(&event);
    if (!dispatched) {
        return false;
    }

    const bool resumed = co->yield_ex(-1);
    if (!resumed || !request->completed) {
        // Cancel on cancellation or an explicit resume before AIO completion so the callback
        // never resumes an already-continued or exited coroutine.
        dispatched->set_canceled(true);
        return false;
    }
    return true;
}

const php_mongodb_runtime_hooks mongodb_hooks = {
    mongodb_runtime_active,
    mongodb_runtime_poll,
    mongodb_runtime_sleep,
    mongodb_runtime_work,
    mongodb_runtime_acquire,
    mongodb_runtime_release,
    mongodb_runtime_forget,
};

}  // namespace

void php_swoole_mongodb_minit(int module_number) {
    (void) module_number;
    resolve_mongodb_runtime();
}

void php_swoole_mongodb_rinit() {
    auto register_fn = resolve_mongodb_runtime();
    if (!register_fn) {
        return;
    }
    if (mongodb_state) {
        return;
    }
    auto *state = new MongodbRuntimeState();
    state->pid = getpid();
    if (!register_fn(PHP_MONGODB_RUNTIME_ABI, sizeof(mongodb_hooks), &mongodb_hooks)) {
        delete state;
        php_error_docref(nullptr, E_WARNING, "MongoDB runtime ABI is incompatible with Swoole");
        return;
    }
    state->registered = true;
    mongodb_state = state;
}

void php_swoole_mongodb_rshutdown() {
    auto *state = mongodb_state;
    if (!state) {
        return;
    }
    mongodb_check_process(state);
    auto register_fn = mongodb_register.load(std::memory_order_acquire);
    if (state->registered && register_fn) {
        // Unregister first so later MongoDB request-client teardown uses native waits.
        register_fn(PHP_MONGODB_RUNTIME_ABI, sizeof(mongodb_hooks), nullptr);
        state->registered = false;
    }
    mongodb_state = nullptr;
    delete state;
}

bool php_swoole_mongodb_is_native_available() {
    return mongodb_state && mongodb_state->registered;
}

#endif  // SW_USE_MONGODB
