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

#include "swoole_coroutine.h"
#include "swoole_coroutine_api.h"
#include "swoole_util.h"

namespace swoole {

SW_THREAD_LOCAL Coroutine *Coroutine::current = nullptr;
SW_THREAD_LOCAL CoroutineId Coroutine::last_cid = 0;
SW_THREAD_LOCAL CoroutineId Coroutine::socket_bound_cid = 0;
SW_THREAD_LOCAL std::unordered_map<CoroutineId, Coroutine *> Coroutine::coroutines;
SW_THREAD_LOCAL uint64_t Coroutine::peak_num = 0;
SW_THREAD_LOCAL bool Coroutine::activated = false;

SW_THREAD_LOCAL size_t Coroutine::stack_size = SW_DEFAULT_C_STACK_SIZE;
SW_THREAD_LOCAL Coroutine::SwapCallback Coroutine::on_yield = nullptr;
SW_THREAD_LOCAL Coroutine::SwapCallback Coroutine::on_resume = nullptr;
SW_THREAD_LOCAL Coroutine::SwapCallback Coroutine::on_close = nullptr;
SW_THREAD_LOCAL Coroutine::BailoutCallback Coroutine::on_bailout = nullptr;

#ifdef SW_USE_THREAD_CONTEXT
namespace coroutine {
void thread_context_init();
void thread_context_clean();
}  // namespace coroutine
#endif

void Coroutine::activate() {
#ifdef SW_USE_THREAD_CONTEXT
    coroutine::thread_context_init();
#endif
    activated = true;
    on_bailout = nullptr;
}

void Coroutine::deactivate() {
#ifdef SW_USE_THREAD_CONTEXT
    coroutine::thread_context_clean();
#endif
    activated = false;
    on_bailout = []() {
        // The coroutine scheduler has been destroyed,
        // Can not resume any coroutine
        // Expect that never here
        swoole_error("have been bailout, can not resume any coroutine");
    };
}

#ifdef SW_CORO_TIME
void Coroutine::calc_execute_usec(Coroutine *yield_coroutine, Coroutine *resume_coroutine) {
    int64_t current_usec = time<seconds_type>(true);
    if (yield_coroutine) {
        yield_coroutine->execute_usec += current_usec - yield_coroutine->switch_usec;
    }

    if (resume_coroutine) {
        resume_coroutine->switch_usec = current_usec;
    }
}
#endif

Coroutine::Coroutine(const CoroutineFunc &fn, void *private_data) : ctx(stack_size, fn, private_data) {
    cid = ++last_cid;
    coroutines[cid] = this;
    if (sw_unlikely(count() > peak_num)) {
        peak_num = count();
    }
    if (!activated) {
        activate();
    }
}

void Coroutine::check_end() {
    if (ctx.is_end()) {
        close();
    } else if (sw_unlikely(on_bailout)) {
        SW_ASSERT(current == nullptr);
        on_bailout();
    }
}

CoroutineId Coroutine::run() {
    const CoroutineId _cid = cid;
    set_origin(current);
    current = this;
    CALC_EXECUTE_USEC(origin, nullptr);
    state = STATE_RUNNING;
    ctx.swap_in();
    check_end();
    return _cid;
}

void Coroutine::yield() {
    SW_ASSERT(current == this || on_bailout != nullptr);
    state = STATE_WAITING;
    resume_code_ = RC_OK;
    if (sw_likely(on_yield && task)) {
        on_yield(task);
    }
    current = origin;

    CALC_EXECUTE_USEC(this, current);
    ctx.swap_out();
}

void Coroutine::yield(CancelFunc *cancel_fn) {
    set_cancel_fn(cancel_fn);
    ON_SCOPE_EXIT {
        set_cancel_fn(nullptr);
    };
    yield();
}

bool Coroutine::yield_ex(double timeout) {
    TimerNode *timer = nullptr;
    TimerCallback timer_callback = [this](Timer *timer, TimerNode *tnode) { resume_on_timeout(); };

    if (timeout > 0) {
        timer = swoole_timer_add(timeout, false, timer_callback, nullptr);
    }

    CancelFunc cancel_fn = [](Coroutine *co) {
        co->resume();
        return true;
    };

    yield(&cancel_fn);

    // A surrounding operation may time out before this wait's own timer fires.
    if (timer) {
        swoole_timer_del(timer);
    }
    if (is_timedout()) {
        swoole_set_last_error(SW_ERROR_CO_TIMEDOUT);
        return false;
    }
    if (is_canceled()) {
        swoole_set_last_error(SW_ERROR_CO_CANCELED);
        return false;
    }
    return true;
}

void Coroutine::resume() {
    SW_ASSERT(current != this);
    // Stopping the reactor does not abort the current timer/I/O completion batch. Do not let a
    // later completion restore another PHP context and overwrite a pending termination exception.
    if (sw_unlikely(on_bailout || (sw_reactor() && sw_reactor()->terminated))) {
        return;
    }
    state = STATE_RUNNING;
    if (sw_likely(on_resume && task)) {
        on_resume(task);
    }
    set_origin(current);
    current = this;

    CALC_EXECUTE_USEC(origin, this);
    ctx.swap_in();
    check_end();
}

bool Coroutine::cancel() {
    // Cancellation callbacks assume resume() actually runs the coroutine. Reporting success when
    // termination prevents that resume can trap native cleanup loops waiting for the coroutine to leave.
    if (!cancel_fn_ || sw_unlikely(on_bailout || (sw_reactor() && sw_reactor()->terminated))) {
        swoole_set_last_error(SW_ERROR_CO_CANNOT_CANCEL);
        return false;
    }
    auto fn = *cancel_fn_;
    set_cancel_fn(nullptr);
    resume_code_ = RC_CANCELED;
    return fn(this);
}

void Coroutine::defer(const Callback &cb, void *data, Cleanup discard) {
    if (!defer_tasks_) {
        defer_tasks_ = new CallbackManager();
    }
    defer_tasks_->prepend(cb, data, discard);
}

void Coroutine::run_defers() {
    // A task may discard all tasks and register new ones, so the manager is looked up again on each round.
    while (defer_tasks_ && !defer_tasks_->empty()) {
        defer_tasks_->execute();
    }
    discard_defers();
}

void Coroutine::discard_defers() {
    delete std::exchange(defer_tasks_, nullptr);
}

void Coroutine::close() {
    SW_ASSERT(current == this);
    state = STATE_END;
    run_defers();
    if (on_close && task) {
        on_close(task);
    }
#if !defined(SW_USE_THREAD_CONTEXT) && defined(SW_CONTEXT_DETECT_STACK_USAGE)
    swoole_trace_log(SW_TRACE_CONTEXT,
                     "coroutine#%" PRId64 " stack memory use less than %zd bytes",
                     get_cid(),
                     ctx.get_stack_usage());
#endif
    current = origin;
    coroutines.erase(cid);
    /*
     * The coroutines resumed by this coroutine may still be suspended.
     * Their origin must be cleared so that they will never reference the released memory of this coroutine.
     */
    while (first_child) {
        Coroutine *child = first_child;
        first_child = child->next_sibling;
        child->origin = nullptr;
        child->prev_sibling = nullptr;
        child->next_sibling = nullptr;
    }
    set_origin(nullptr);
    delete this;
}

void Coroutine::set_origin(Coroutine *co) {
    if (origin == co) {
        return;
    }
    if (origin) {
        if (prev_sibling) {
            prev_sibling->next_sibling = next_sibling;
        } else {
            origin->first_child = next_sibling;
        }
        if (next_sibling) {
            next_sibling->prev_sibling = prev_sibling;
        }
        prev_sibling = next_sibling = nullptr;
    }
    origin = co;
    if (co) {
        next_sibling = co->first_child;
        if (next_sibling) {
            next_sibling->prev_sibling = this;
        }
        co->first_child = this;
    }
}

void Coroutine::print_list() {
    for (auto &coroutine : coroutines) {
        const char *state;
        switch (coroutine.second->state) {
        case STATE_INIT:
            state = "[INIT]";
            break;
        case STATE_WAITING:
            state = "[WAITING]";
            break;
        case STATE_RUNNING:
            state = "[RUNNING]";
            break;
        case STATE_END:
            state = "[END]";
            break;
        default:
            abort();
            return;
        }
        sw_printf("Coroutine\t%" PRId64 "\t%s\n", coroutine.first, state);
    }
}

void Coroutine::print_socket_bound_error(int sock_fd, const char *event_str, CoroutineId bound_cid) {
    socket_bound_cid = bound_cid;
    swoole_fatal_error(SW_ERROR_CO_HAS_BEEN_BOUND,
                       "Socket#%d has already been bound to another coroutine#%" PRId64 ", "
                       "%s of the same socket in coroutine#%" PRId64 " at the same time is not allowed",
                       sock_fd,
                       socket_bound_cid,
                       event_str,
                       get_current_cid());
}

void Coroutine::set_on_yield(const SwapCallback func) {
    on_yield = func;
}

void Coroutine::set_on_resume(const SwapCallback func) {
    on_resume = func;
}

void Coroutine::set_on_close(const SwapCallback func) {
    on_close = func;
}

void Coroutine::bailout(const BailoutCallback &func) {
    Coroutine *co = current;
    if (!co) {
        // marks that it can no longer resume any coroutine
        static BailoutCallback fn = []() {
            // expect that never here
            swoole_error("have been bailout, can not resume any coroutine");
        };
        on_bailout = fn;
        return;
    }
    if (!func) {
        swoole_error("bailout without callback function");
    }
    on_bailout = func;
    // find the coroutine which is closest to the main
    while (co->origin) {
        co = co->origin;
    }
    // it will jump to main context directly (it also breaks contexts)
    co->yield();
    // expect that never here
    exit(SW_CORO_BAILOUT_EXIT_CODE);
}

namespace coroutine {
bool run(const CoroutineFunc &fn, void *arg) {
    if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) < 0) {
        return false;
    }
    Coroutine::activate();
    CoroutineId cid = Coroutine::create(fn, arg);
    swoole_event_wait();
    Coroutine::deactivate();
    return cid > 0;
}
}  // namespace coroutine
}  // namespace swoole

uint8_t swoole_coroutine_is_in() {
    return !!swoole::Coroutine::get_current();
}

swoole::CoroutineId swoole_coroutine_create(void (*routine)(void *), void *arg) {
    if (sw_likely(swoole_event_is_available())) {
        return swoole::Coroutine::create(routine, arg);
    } else {
        if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) < 0) {
            return -1;
        }
        swoole::Coroutine::activate();
        swoole::CoroutineId cid = swoole::Coroutine::create(routine, arg);
        swoole_event_wait();
        swoole::Coroutine::deactivate();
        return cid;
    }
}

swoole::CoroutineId swoole_coroutine_get_id() {
    return swoole::Coroutine::get_current_cid();
}

swoole::Coroutine *swoole_coroutine_get(swoole::CoroutineId cid) {
    return swoole::Coroutine::get_by_cid(cid);
}

size_t swoole_coroutine_count() {
    return swoole::Coroutine::coroutines.size();
}

void swoole_coroutine_defer(const swoole::Callback &cb, void *data, swoole::Cleanup discard) {
    swoole::Coroutine::get_current_safe()->defer(cb, data, discard);
}

/**
 * for gdb
 */
static decltype(swoole::Coroutine::coroutines)::iterator gdb_iterator_;

void swoole_coroutine_iterator_reset() {
    gdb_iterator_ = swoole::Coroutine::coroutines.begin();
}

swoole::Coroutine *swoole_coroutine_iterator_each() {
    if (gdb_iterator_ == swoole::Coroutine::coroutines.end()) {
        return nullptr;
    }
    swoole::Coroutine *co = gdb_iterator_->second;
    ++gdb_iterator_;
    return co;
}
