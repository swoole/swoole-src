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
*/

#include "php_swoole_cxx.h"

#if PHP_VERSION_ID >= 80600

#include "swoole_coroutine.h"
#include "swoole_coroutine_api.h"

#include <chrono>
#include <cmath>
#include <vector>

BEGIN_EXTERN_C()
#include "Zend/zend_enum.h"
#include "Zend/zend_interfaces.h"
#include "main/php_poll.h"
END_EXTERN_C()

bool php_swoole_io_poll_enabled();

namespace {
using swoole::Coroutine;

zend_class_entry *context_ce;
zend_class_entry *watcher_ce;
zend_class_entry *handle_ce;
zend_class_entry *event_ce;
zend_class_entry *backend_ce;
zend_class_entry *duration_ce;
zend_object_handlers context_handlers;
zend_object_handlers watcher_handlers;
decltype(zend_class_entry::create_object) native_create_context;

// An add, remove or rearm during a suspended wait changes the descriptor set.
// Defer the restart until the mutating call is complete, and invalidate stale
// wakeups if cancellation or readiness won the race.
struct PendingWait {
    Coroutine *co = Coroutine::get_current();
    std::shared_ptr<bool> changed;

    void refresh() {
        if (co && !changed) {
            changed = std::make_shared<bool>(true);
            swoole_event_defer(
                [co = co, changed = changed](void *) {
                    if (*changed) {
                        co->resume();
                    }
                },
                nullptr);
        }
    }

    ~PendingWait() {
        if (changed) {
            *changed = false;
        }
    }
};

struct Context {
    HashTable watchers;
    PendingWait *waiting;
    size_t cursor;
    void refresh() {
        if (waiting) {
            waiting->refresh();
        }
    }
    bool constructed;
    zend_object std;
};

zend_class_entry *lookup(const char *name);

struct Watcher {
    Context *owner;  // Weak. The context detaches all its watchers before destruction.
    swSocketFd fd;
    uint32_t events;
    uint32_t triggered;
    bool disarmed;
    bool closed;
    enum { Handle, Data, Count };
    zval refs[Count];
    zend_object std;

    php_poll_handle_object *handle() {
        return PHP_POLL_HANDLE_OBJ_FROM_ZV(&refs[Handle]);
    }

    bool buffered() {
#if PHP_VERSION_ID >= 80601
        auto *ops = php_poll_handle_get_ext_ops(handle()->ops);
        return ops && ops->has_buffered_data && ops->has_buffered_data(handle());
#else
        // PHP 8.6.0 predates the optional handle buffer callback.
        if (Z_OBJCE(refs[Handle]) != lookup("streampollhandle")) {
            return false;
        }
        zval resource;
        zend_call_method_with_0_params(Z_OBJ(refs[Handle]), nullptr, nullptr, "getstream", &resource);
        auto *stream = php_stream_from_zval_no_verify_no_error(&resource);
        bool ready = stream && stream->readpos < stream->writepos;
        zval_ptr_dtor(&resource);
        return ready;
#endif
    }
};

Context *context(zend_object *obj) {
    return ZEND_CONTAINER_OF(obj, Context, std);
}

Watcher *watcher(zend_object *obj) {
    return ZEND_CONTAINER_OF(obj, Watcher, std);
}

zend_class_entry *lookup(const char *name) {
    return static_cast<zend_class_entry *>(zend_hash_str_find_ptr(CG(class_table), name, strlen(name)));
}

zend_object *create_context(zend_class_entry *ce) {
    // A context and its watchers must keep the same implementation for their
    // whole lifetime, including when another coroutine changes the hook flags.
    if (!php_swoole_io_poll_enabled()) {
        return native_create_context(ce);
    }
    auto *ctx = static_cast<Context *>(zend_object_alloc(sizeof(Context), ce));
    zend_object_std_init(&ctx->std, ce);
    object_properties_init(&ctx->std, ce);
    ctx->std.handlers = &context_handlers;
    zend_hash_init(&ctx->watchers, 8, nullptr, ZVAL_PTR_DTOR, false);
    return &ctx->std;
}

void free_context(zend_object *obj) {
    auto *ctx = context(obj);
    zval *value;
    ZEND_HASH_FOREACH_VAL(&ctx->watchers, value) {
        watcher(Z_OBJ_P(value))->owner = nullptr;
    }
    ZEND_HASH_FOREACH_END();
    zend_hash_destroy(&ctx->watchers);
    zend_object_std_dtor(obj);
}

void free_watcher(zend_object *obj) {
    for (auto &ref : watcher(obj)->refs) {
        zval_ptr_dtor(&ref);
    }
    zend_object_std_dtor(obj);
}

HashTable *context_gc(zend_object *obj, zval **table, int *n) {
    // The hash table is embedded in Context. Only its values belong to
    // the GC graph, so Zend must never collect the table independently.
    auto *buffer = zend_get_gc_buffer_create();
    zval *value;
    ZEND_HASH_FOREACH_VAL(&context(obj)->watchers, value) {
        zend_get_gc_buffer_add_zval(buffer, value);
    }
    ZEND_HASH_FOREACH_END();
    zend_get_gc_buffer_use(buffer, table, n);
    return nullptr;
}

HashTable *watcher_gc(zend_object *obj, zval **table, int *n) {
    *table = watcher(obj)->refs;
    *n = Watcher::Count;
    return nullptr;
}

void detach(Watcher *w) {
    auto *ctx = w->owner;
    ctx->refresh();
    w->owner = nullptr;
    zend_hash_index_del(&ctx->watchers, w->fd);
}

bool active(Watcher *w) {
    if (!w->owner) {
        return false;
    }
    // A closed resource can lose its fd to a new stream before the next wait.
    if (php_poll_handle_get_fd(w->handle()) != w->fd) {
        w->closed = true;
        detach(w);
        return false;
    }
    return true;
}

uint32_t event_bit(zend_object *event) {
    return 1u << (zend_enum_fetch_case_id(event) - 1);
}

void unsupported(const char *option) {
    zend_throw_exception_ex(lookup("io\\poll\\pollexception"),
                            0,
                            "Swoole does not support %s. Remove this option to use Swoole. "
                            "For native PHP Io\\Poll, disable SWOOLE_HOOK_STREAM_FUNCTION before creating the context "
                            "or disable the Swoole extension.",
                            option);
}

uint32_t parse_events(HashTable *events, int argument) {
    uint32_t mask = 0;
    zval *value;
    ZEND_HASH_FOREACH_VAL(events, value) {
        if (Z_TYPE_P(value) != IS_OBJECT || Z_OBJCE_P(value) != event_ce) {
            mask = 0;
            break;
        }
        mask |= event_bit(Z_OBJ_P(value));
    }
    ZEND_HASH_FOREACH_END();
    if (!mask) {
        zend_argument_type_error(argument, "must be array of Event enums");
    } else if (mask & PHP_POLL_ET) {
        unsupported("Event::EdgeTriggered");
    }
    return mask;
}

void event_list(zval *result, uint32_t mask) {
    array_init(result);
    for (int id = 1; mask; id++, mask >>= 1) {
        if (mask & 1) {
            auto *event = zend_enum_get_case_by_id(event_ce, id);
            GC_ADDREF(event);
            add_next_index_object(result, event);
        }
    }
}

ZEND_NAMED_FUNCTION(context_construct) {
    zend_object *backend = nullptr;
    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_OBJ_OF_CLASS(backend, backend_ce)
    ZEND_PARSE_PARAMETERS_END();

    auto *ctx = context(Z_OBJ_P(ZEND_THIS));
    if (ctx->constructed) {
        zend_throw_error(nullptr, "Io\\Poll\\Context object is already constructed");
        RETURN_THROWS();
    }
    if (backend && backend != zend_enum_get_case_cstr(backend_ce, "Auto")) {
        std::string option("Backend::");
        option += Z_STRVAL_P(zend_enum_fetch_case_name(backend));
        unsupported(option.c_str());
        RETURN_THROWS();
    }
    ctx->constructed = true;
}

ZEND_NAMED_FUNCTION(context_backend) {
    ZEND_PARSE_PARAMETERS_NONE();
    // PHP has no IOCP enum. Report its Windows backend name for API compatibility.
#if defined(_WIN32)
    const char *name = "WSAPoll";
#elif defined(HAVE_EPOLL)
    const char *name = "Epoll";
#elif defined(HAVE_KQUEUE)
    const char *name = "Kqueue";
#else
    const char *name = "Poll";
#endif
    RETURN_OBJ_COPY(zend_enum_get_case_cstr(backend_ce, name));
}

#ifdef HAVE_EPOLL
// The immediate poll probe always reports regular files and /dev/null as
// ready. Reject them at registration, as an epoll reactor cannot watch them.
bool is_pollable(swSocketFd fd) {
    struct stat st;
    if (fstat(fd, &st) < 0 || S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)) {
        return false;
    }
    if (S_ISCHR(st.st_mode)) {
        struct stat null_device;
        return stat("/dev/null", &null_device) != 0 || st.st_rdev != null_device.st_rdev;
    }
    return true;
}
#endif

ZEND_NAMED_FUNCTION(context_add) {
    zval *handle, *data = nullptr;
    HashTable *events;
    ZEND_PARSE_PARAMETERS_START(2, 3)
    Z_PARAM_OBJECT_OF_CLASS(handle, handle_ce)
    Z_PARAM_ARRAY_HT(events)
    Z_PARAM_OPTIONAL
    Z_PARAM_ZVAL(data)
    ZEND_PARSE_PARAMETERS_END();

    uint32_t mask = parse_events(events, 2);
    if (EG(exception)) {
        RETURN_THROWS();
    }
    auto fd = php_poll_handle_get_fd(PHP_POLL_HANDLE_OBJ_FROM_ZV(handle));
    if (fd == SOCK_ERR) {
        if (!EG(exception)) {
            zend_throw_exception(lookup("io\\poll\\invalidhandleexception"), "Invalid handle for polling", 0);
        }
        RETURN_THROWS();
    }
#ifdef HAVE_EPOLL
    if (!is_pollable(fd)) {
        zend_throw_exception(
            lookup("io\\poll\\failedhandleaddexception"), "Failed to add handle", PHP_POLL_ERR_NOSUPPORT);
        RETURN_THROWS();
    }
#endif
    auto *ctx = context(Z_OBJ_P(ZEND_THIS));
    if (auto *old = zend_hash_index_find(&ctx->watchers, fd)) {
        if (active(watcher(Z_OBJ_P(old)))) {
            zend_throw_exception(lookup("io\\poll\\handlealreadywatchedexception"), "Handle already added", 0);
            RETURN_THROWS();
        }
    }

    auto *w = static_cast<Watcher *>(zend_object_alloc(sizeof(Watcher), watcher_ce));
    zend_object_std_init(&w->std, watcher_ce);
    object_properties_init(&w->std, watcher_ce);
    w->std.handlers = &watcher_handlers;
    w->owner = ctx;
    w->fd = fd;
    w->events = mask;
    ZVAL_COPY(&w->refs[Watcher::Handle], handle);
    if (data) {
        ZVAL_COPY(&w->refs[Watcher::Data], data);
    } else {
        ZVAL_NULL(&w->refs[Watcher::Data]);
    }
    ZVAL_OBJ(return_value, &w->std);
    if (!zend_hash_index_add(&ctx->watchers, fd, return_value)) {
        // Retiring a stale watcher can invoke a user data destructor that adds this fd.
        w->owner = nullptr;
        zend_throw_exception(lookup("io\\poll\\handlealreadywatchedexception"), "Handle already added", 0);
        RETURN_THROWS();
    }
    GC_ADDREF(&w->std);
    ctx->refresh();
}

ZEND_NAMED_FUNCTION(watcher_handle) {
    ZEND_PARSE_PARAMETERS_NONE();
    RETURN_COPY(&watcher(Z_OBJ_P(ZEND_THIS))->refs[Watcher::Handle]);
}

ZEND_NAMED_FUNCTION(watcher_data) {
    ZEND_PARSE_PARAMETERS_NONE();
    RETURN_COPY(&watcher(Z_OBJ_P(ZEND_THIS))->refs[Watcher::Data]);
}

ZEND_NAMED_FUNCTION(watcher_events) {
    ZEND_PARSE_PARAMETERS_NONE();
    event_list(return_value, watcher(Z_OBJ_P(ZEND_THIS))->events);
}

ZEND_NAMED_FUNCTION(watcher_triggered) {
    ZEND_PARSE_PARAMETERS_NONE();
    event_list(return_value, watcher(Z_OBJ_P(ZEND_THIS))->triggered);
}

ZEND_NAMED_FUNCTION(watcher_has_triggered) {
    zend_object *event;
    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_OBJ_OF_CLASS(event, event_ce)
    ZEND_PARSE_PARAMETERS_END();
    RETURN_BOOL(watcher(Z_OBJ_P(ZEND_THIS))->triggered & event_bit(event));
}

ZEND_NAMED_FUNCTION(watcher_active) {
    ZEND_PARSE_PARAMETERS_NONE();
    RETURN_BOOL(active(watcher(Z_OBJ_P(ZEND_THIS))));
}

void modify(Watcher *w, HashTable *events, zval *data) {
    uint32_t mask = events ? parse_events(events, 1) : 0;
    if (EG(exception)) {
        return;
    }
    if (!active(w)) {
        zend_throw_exception(lookup("io\\poll\\inactivewatcherexception"), "Cannot modify inactive watcher", 0);
        return;
    }
    if (events) {
        w->events = mask;
        w->disarmed = false;
        w->owner->refresh();
    }
    if (data) {
        auto old = w->refs[Watcher::Data];
        ZVAL_COPY(&w->refs[Watcher::Data], data);
        zval_ptr_dtor(&old);
    }
}

ZEND_NAMED_FUNCTION(watcher_modify) {
    HashTable *events;
    zval *data = nullptr;
    ZEND_PARSE_PARAMETERS_START(1, 2)
    Z_PARAM_ARRAY_HT(events)
    Z_PARAM_OPTIONAL
    Z_PARAM_ZVAL(data)
    ZEND_PARSE_PARAMETERS_END();
    modify(watcher(Z_OBJ_P(ZEND_THIS)), events, data);
}

ZEND_NAMED_FUNCTION(watcher_modify_events) {
    HashTable *events;
    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_ARRAY_HT(events)
    ZEND_PARSE_PARAMETERS_END();
    modify(watcher(Z_OBJ_P(ZEND_THIS)), events, nullptr);
}

ZEND_NAMED_FUNCTION(watcher_modify_data) {
    zval *data;
    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_ZVAL(data)
    ZEND_PARSE_PARAMETERS_END();
    modify(watcher(Z_OBJ_P(ZEND_THIS)), nullptr, data);
}

ZEND_NAMED_FUNCTION(watcher_remove) {
    ZEND_PARSE_PARAMETERS_NONE();
    auto *w = watcher(Z_OBJ_P(ZEND_THIS));
    if (active(w)) {
        detach(w);
    } else if (!w->closed) {
        zend_throw_exception(lookup("io\\poll\\inactivewatcherexception"), "Cannot remove inactive watcher", 0);
    }
}

short poll_events(uint32_t mask) {
    short events = 0;
    if (mask & PHP_POLL_READ) {
        events |= POLLIN;
    }
    if (mask & PHP_POLL_WRITE) {
        events |= POLLOUT;
    }
#ifdef POLLRDHUP
    if (mask & PHP_POLL_RDHUP) {
        events |= POLLRDHUP;
    }
#endif
    return events;
}

uint32_t triggered_events(short events) {
    uint32_t result = 0;
    if (events & POLLIN) {
        result |= PHP_POLL_READ;
    }
    if (events & POLLOUT) {
        result |= PHP_POLL_WRITE;
    }
    if (events & POLLERR) {
        result |= PHP_POLL_ERROR;
    }
    if (events & POLLHUP) {
        result |= PHP_POLL_HUP;
    }
#ifdef POLLRDHUP
    if (events & POLLRDHUP) {
        result |= PHP_POLL_RDHUP;
    }
#endif
    return result;
}

double timeout_seconds(zend_object *duration) {
    if (!duration) {
        return -1;
    }
    zval rv;
    if (zend_is_true(zend_read_property(duration_ce, duration, ZEND_STRL("negative"), false, &rv))) {
        zend_argument_value_error(1, "must not be negative");
        return 0;
    }
    double sec = Z_LVAL_P(zend_read_property(duration_ce, duration, ZEND_STRL("seconds"), false, &rv));
    return sec + Z_LVAL_P(zend_read_property(duration_ce, duration, ZEND_STRL("nanoseconds"), false, &rv)) / 1e9;
}

void wait_failed(int code) {
    if (!EG(exception)) {
        zend_throw_exception(lookup("io\\poll\\failedpollwaitexception"), "Poll wait failed", code);
    }
}

// Rotate the first result so a permanently ready fd cannot starve later
// watchers when maxEvents is small. Disarm only the watchers delivered.
void deliver(Context *ctx, const std::vector<pollfd> &fds, zend_long limit, zval *result) {
    array_init(result);
    for (size_t i = 0; i < fds.size(); i++) {
        const auto &fd = fds[(ctx->cursor + i) % fds.size()];
        auto *slot = zend_hash_index_find(&ctx->watchers, fd.fd);
        if (!slot) {
            continue;
        }
        auto *w = watcher(Z_OBJ_P(slot));
        if (!active(w) || w->disarmed) {
            continue;
        }
        uint32_t events = triggered_events(fd.revents);
        if ((w->events & PHP_POLL_READ) && w->buffered()) {
            events |= PHP_POLL_READ;
        }
        if (!events) {
            continue;
        }
        w->triggered = events;
        w->disarmed = w->events & PHP_POLL_ONESHOT;
        if (w->disarmed) {
            ctx->refresh();
        }
        GC_ADDREF(&w->std);
        add_next_index_object(result, &w->std);
        if (zend_hash_num_elements(Z_ARRVAL_P(result)) >= limit) {
            ctx->cursor = (ctx->cursor + i + 1) % fds.size();
            break;
        }
    }
}

void wait_for_events(Context *ctx, double timeout, zend_long limit, zval *result) {
    using Clock = std::chrono::steady_clock;
    auto start = Clock::now();
    std::vector<pollfd> fds;
    fds.reserve(zend_hash_num_elements(&ctx->watchers));
    while (true) {
        fds.clear();
        bool buffered = false;
        zval *value;
        ZEND_HASH_FOREACH_VAL(&ctx->watchers, value) {
            auto *w = watcher(Z_OBJ_P(value));
            if (active(w) && !w->disarmed) {
                fds.push_back({w->fd, poll_events(w->events), 0});
                buffered |= (w->events & PHP_POLL_READ) && w->buffered();
            }
        }
        ZEND_HASH_FOREACH_END();

        // Round positive fractions up and split long durations into bounded
        // intervals. A zero timeout must never suspend the current coroutine.
        int ms = -1;
        if (buffered || timeout == 0) {
            ms = 0;
        } else if (timeout > 0) {
            double remaining = timeout - std::chrono::duration<double>(Clock::now() - start).count();
            ms = remaining <= 0 ? 0 : static_cast<int>(std::min<double>(INT_MAX, std::ceil(remaining * 1000)));
        }
        if (ms && ctx->waiting) {
            wait_failed(PHP_POLL_ERR_EXISTS);
            return;
        }

        PendingWait pending;
        if (ms) {
            ctx->waiting = &pending;
        }
        int count = swoole_coroutine_poll(fds.data(), static_cast<nfds_t>(fds.size()), ms);
        if (ms) {
            ctx->waiting = nullptr;
        }
        if (pending.changed && !EG(exception) && !pending.co->is_canceled()) {
            continue;
        }
        if (count < 0 || EG(exception)) {
            wait_failed(errno == ECANCELED || errno == EINTR ? PHP_POLL_ERR_INTERRUPTED : PHP_POLL_ERR_SYSTEM);
            return;
        }
        if (count == 0 && !buffered && ms == INT_MAX) {
            continue;
        }
        deliver(ctx, fds, limit, result);
        return;
    }
}

ZEND_NAMED_FUNCTION(context_wait) {
    zend_object *duration = nullptr;
    zend_long max_events = 0;
    bool unlimited = true;
    ZEND_PARSE_PARAMETERS_START(0, 2)
    Z_PARAM_OPTIONAL
    Z_PARAM_OBJ_OF_CLASS_OR_NULL(duration, duration_ce)
    Z_PARAM_LONG_OR_NULL(max_events, unlimited)
    ZEND_PARSE_PARAMETERS_END();

    double timeout = timeout_seconds(duration);
    if (EG(exception)) {
        RETURN_THROWS();
    }
    if (!unlimited && max_events <= 0) {
        zend_argument_value_error(2, "must be greater than 0");
        RETURN_THROWS();
    }
    if (max_events > INT_MAX) {
        zend_argument_value_error(2, "must be less than or equal to %d", INT_MAX);
        RETURN_THROWS();
    }
    wait_for_events(context(Z_OBJ_P(ZEND_THIS)), timeout, unlimited ? INT_MAX : max_events, return_value);
}

// Retain PHP's classes, method signatures and argument metadata. Dispatch on
// the receiver, so even first-class callables survive runtime hook changes.
template <zif_handler handler>
struct Method {
    static zif_handler original;
    static ZEND_NAMED_FUNCTION(dispatch) {
        auto *handlers = Z_OBJ_HT_P(ZEND_THIS);
        auto fn = handlers == &context_handlers || handlers == &watcher_handlers ? handler : original;
        fn(INTERNAL_FUNCTION_PARAM_PASSTHRU);
    }

    static void install(zend_class_entry *ce, const char *name, bool enable) {
        auto *fn = static_cast<zend_function *>(zend_hash_str_find_ptr(&ce->function_table, name, strlen(name)));
        if (enable) {
            original = fn->internal_function.handler;
            fn->internal_function.handler = dispatch;
        } else {
            fn->internal_function.handler = original;
        }
    }
};

template <zif_handler handler>
zif_handler Method<handler>::original;

void hook_methods(bool enable) {
    Method<context_construct>::install(context_ce, "__construct", enable);
    Method<context_add>::install(context_ce, "add", enable);
    Method<context_wait>::install(context_ce, "wait", enable);
    Method<context_backend>::install(context_ce, "getbackend", enable);
    Method<watcher_handle>::install(watcher_ce, "gethandle", enable);
    Method<watcher_data>::install(watcher_ce, "getdata", enable);
    Method<watcher_events>::install(watcher_ce, "getwatchedevents", enable);
    Method<watcher_triggered>::install(watcher_ce, "gettriggeredevents", enable);
    Method<watcher_has_triggered>::install(watcher_ce, "hastriggered", enable);
    Method<watcher_active>::install(watcher_ce, "isactive", enable);
    Method<watcher_modify>::install(watcher_ce, "modify", enable);
    Method<watcher_modify_events>::install(watcher_ce, "modifyevents", enable);
    Method<watcher_modify_data>::install(watcher_ce, "modifydata", enable);
    Method<watcher_remove>::install(watcher_ce, "remove", enable);
}
}  // namespace

void php_swoole_io_poll_minit() {
    context_ce = lookup("io\\poll\\context");
    watcher_ce = lookup("io\\poll\\watcher");
    handle_ce = lookup("io\\poll\\handle");
    backend_ce = lookup("io\\poll\\backend");
    event_ce = lookup("io\\poll\\event");
    duration_ce = lookup("time\\duration");

    context_handlers = std_object_handlers;
    context_handlers.offset = offsetof(Context, std);
    context_handlers.free_obj = free_context;
    context_handlers.get_gc = context_gc;
    context_handlers.clone_obj = nullptr;
    watcher_handlers = std_object_handlers;
    watcher_handlers.offset = offsetof(Watcher, std);
    watcher_handlers.free_obj = free_watcher;
    watcher_handlers.get_gc = watcher_gc;
    watcher_handlers.clone_obj = nullptr;

    native_create_context = context_ce->create_object;
    context_ce->create_object = create_context;
    hook_methods(true);
}

void php_swoole_io_poll_mshutdown() {
    context_ce->create_object = native_create_context;
    hook_methods(false);
}
#endif
