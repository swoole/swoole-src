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

#include "swoole_reactor.h"
#include "swoole_timer.h"
#include "swoole_util.h"

#include <algorithm>
#include <cstring>

namespace swoole {
static void noop_user_timer_destructor(TimerNode *) {}

static TimerDestructor user_timer_destructor = noop_user_timer_destructor;

TimerDestructor Timer::set_user_destructor(TimerDestructor destructor) {
    const auto previous = user_timer_destructor;
    user_timer_destructor = destructor ? destructor : noop_user_timer_destructor;
    return previous;
}

Timer::Timer(bool manually_trigger) : map(SW_CORE_MAP_INIT_SIZE) {
    heap_.reserve(SW_CORE_MAP_INIT_SIZE);
    _current_id = -1;
    next_msec_ = -1;
    _next_id = 1;
    base_time = get_absolute_msec();
    init(manually_trigger);
}

void Timer::init(bool manually_trigger) {
    if (manually_trigger) {
        set = [](Timer *, int64_t) -> int { return SW_OK; };
        close = [](Timer *) {};
        return;
    }
    if (SwooleTG.reactor) {
        init_with_reactor(SwooleTG.reactor);
    } else {
        init_with_system_timer();
    }
}

void Timer::release_node(TimerNode *tnode) {
    if (tnode->type == TimerNode::TYPE_USER) {
        user_timer_destructor(tnode);
    }
    node_pool_.destroy(tnode);
}

void Timer::init_with_reactor(Reactor *reactor) {
    reactor_ = reactor;
    set = [](Timer *timer, int64_t exec_msec) -> int {
        // Limit only this wait. select() recomputes the remaining time from the original deadline.
        timer->reactor_->timeout_msec = static_cast<int>(std::min<int64_t>(exec_msec, INT_MAX));
        return SW_OK;
    };
    close = [](Timer *timer) {
        // Both callbacks capture this Timer. Remove them while the owner reactor is still alive,
        // before switching backends or releasing the Timer independently of the event loop.
        auto *reactor = timer->reactor_;
        reactor->timeout_msec = -1;
        reactor->set_end_callback(Reactor::PRIORITY_TIMER, {});
        reactor->set_exit_condition(Reactor::EXIT_CONDITION_TIMER, {});
        timer->reactor_ = nullptr;
    };

    reactor->set_end_callback(Reactor::PRIORITY_TIMER, [this](Reactor *) { select(); });

    reactor->set_exit_condition(Reactor::EXIT_CONDITION_TIMER,
                                [this](Reactor *reactor, size_t &event_num) -> bool { return count() == 0; });

    reactor->add_destroy_callback([reactor](void *) {
        // Never capture the Timer: it may already have been freed or rebound. A detached manual
        // timer, or one bound to another reactor, must survive destruction of this old reactor.
        if (swoole_timer_is_available() && sw_timer()->get_reactor() == reactor) {
            swoole_timer_free();
        }
    });
}

void Timer::reinit(bool manually_trigger) {
    close(this);
    reactor_ = nullptr;
    init(manually_trigger);
    set(this, next_msec_);
}

Timer::~Timer() {
    if (close) {
        close(this);
    }
    // The heap only indexes TimerNodes. Its vector destructor never dereferences these
    // pointers, so pending timers and the index storage can still be released in linear time.
    for (const auto &iter : map) {
        release_node(iter.second);
    }
}

void Timer::heap_sift_up(size_t index) const {
    const auto entry = heap_[index];
    while (index > 0) {
        const auto parent = (index - 1) / 2;
        if (heap_[parent].priority <= entry.priority) {
            break;
        }
        heap_[index] = heap_[parent];
        heap_[index].node->heap_index = index;
        index = parent;
    }
    heap_[index] = entry;
    entry.node->heap_index = index;
}

void Timer::heap_sift_down(size_t index) const {
    const auto entry = heap_[index];
    // Check for a leaf before doubling the index, including the single-element case.
    while (index < heap_.size() / 2) {
        auto child = index * 2 + 1;
        if (child + 1 < heap_.size() && heap_[child + 1].priority < heap_[child].priority) {
            ++child;
        }
        if (entry.priority <= heap_[child].priority) {
            break;
        }
        heap_[index] = heap_[child];
        heap_[index].node->heap_index = index;
        index = child;
    }
    heap_[index] = entry;
    entry.node->heap_index = index;
}

void Timer::heap_push(TimerNode *tnode) {
    // vector growth can throw before insertion; the add() caller still owns the TimerNode.
    heap_.push_back({static_cast<uint64_t>(tnode->exec_msec), tnode});
    tnode->heap_index = heap_.size() - 1;
    heap_sift_up(tnode->heap_index);
}

void Timer::heap_remove(TimerNode *tnode) {
    const auto index = tnode->heap_index;
    const auto priority = heap_[index].priority;
    const auto replacement = heap_.back();
    heap_.pop_back();
    if (index < heap_.size()) {
        heap_[index] = replacement;
        replacement.node->heap_index = index;
        if (replacement.priority < priority) {
            heap_sift_up(index);
        } else {
            heap_sift_down(index);
        }
    }
    tnode->heap_index = SIZE_MAX;
}

TimerNode *Timer::add(int64_t _msec, bool persistent, void *data, const TimerCallback &callback) {
    if (sw_unlikely(_msec <= 0)) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_INVALID_PARAMS, "msec value[%" PRId64 "] is invalid", _msec);
        return nullptr;
    }

    const int64_t now_msec = get_relative_msec();
    // Check before allocating an ID or changing the heap/backend timeout.
    if (sw_unlikely(now_msec > INT64_MAX - _msec)) {
        swoole_error_log(
            SW_LOG_WARNING, SW_ERROR_INVALID_PARAMS, "msec value[%" PRId64 "] overflows the timer deadline", _msec);
        return nullptr;
    }

    auto tnode = node_pool_.make_unique();
    tnode->id = _next_id++;
    tnode->data = data;
    tnode->type = TimerNode::TYPE_KERNEL;
    tnode->exec_msec = now_msec + _msec;
    tnode->interval = persistent ? _msec : 0;
    tnode->removed = false;
    tnode->callback = callback;
    tnode->round = get_round();

    if (next_msec_ < 0 || next_msec_ > _msec) {
        set(this, _msec);
        next_msec_ = _msec;
    }

    heap_push(tnode.get());
    // Unlink before the owning unique_ptr releases memory if map insertion throws.
    const auto unlink = [this](TimerNode *node) { heap_remove(node); };
    std::unique_ptr<TimerNode, decltype(unlink)> heap_entry(tnode.get(), unlink);
    map.emplace(tnode->id, tnode.get());
    heap_entry.release();
    swoole_trace_log(SW_TRACE_TIMER,
                     "id=%" PRId64 ", exec_msec=%" PRId64 ", msec=%" PRId64 ", round=%" PRIu64 ", exist=%zu",
                     tnode->id,
                     tnode->exec_msec,
                     _msec,
                     tnode->round,
                     count());
    return tnode.release();
}

void Timer::delay(TimerNode *tnode, int64_t delay_ms) const {
    const int64_t now_ms = get_relative_msec();
    const int64_t base = now_ms < 0 ? tnode->exec_msec : now_ms;
    if (sw_unlikely(delay_ms > 0 && base > INT64_MAX - delay_ms)) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_INVALID_PARAMS, "timer delay overflows the deadline");
        return;
    }
    tnode->exec_msec = base + delay_ms;
    update(tnode);
}

bool Timer::remove(TimerNode *tnode) {
    if (sw_unlikely(!tnode || tnode->removed)) {
        return false;
    }
    if (sw_unlikely(_current_id > 0 && tnode->id == _current_id)) {
        tnode->removed = true;
        swoole_trace_log(SW_TRACE_TIMER,
                         "set-remove: id=%" PRId64 ", exec_msec=%" PRId64 ", round=%" PRIu64 ", exist=%zu",
                         tnode->id,
                         tnode->exec_msec,
                         tnode->round,
                         count());
        return true;
    }
    if (sw_unlikely(!map.erase(tnode->id))) {
        return false;
    }
    heap_remove(tnode);
    swoole_trace_log(SW_TRACE_TIMER,
                     "id=%" PRId64 ", exec_msec=%" PRId64 ", round=%" PRIu64 ", exist=%zu",
                     tnode->id,
                     tnode->exec_msec,
                     tnode->round,
                     count());
    release_node(tnode);
    return true;
}

// Keep the exceptional arithmetic and diagnostics out of select()'s hot stack frame.
static sw_noinline bool advance_overdue_timer(TimerNode *tnode, int64_t now_msec) {
    const auto interval = static_cast<uint64_t>(tnode->interval);
    // Unsigned subtraction also handles an overdue deadline below zero without signed overflow.
    const auto elapsed = static_cast<uint64_t>(now_msec) - static_cast<uint64_t>(tnode->exec_msec);
    // Preserve the original phase and choose the first deadline strictly after the
    // select() snapshot, without replaying callbacks for the skipped periods.
    const auto delay = static_cast<int64_t>(interval - elapsed % interval);
    if (sw_unlikely(now_msec > INT64_MAX - delay)) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_INVALID_PARAMS,
                         "timer#%" PRId64 " cannot be rescheduled: deadline overflow",
                         tnode->id);
        return false;
    }
    tnode->exec_msec = now_msec + delay;
    return true;
}

static sw_inline bool advance_timer_deadline(TimerNode *tnode, int64_t now_msec) {
    if (tnode->exec_msec > now_msec) {
        // A callback may have postponed its own deadline.
        return true;
    }
    const auto interval = static_cast<uint64_t>(tnode->interval);
    const auto add_delay = [](int64_t deadline, uint64_t delay) {
        const auto bits = static_cast<uint64_t>(deadline) + delay;
        int64_t result;
        // Copy the exact-width two's-complement representation instead of overflowing a signed addition.
        std::memcpy(&result, &bits, sizeof(result));
        return result;
    };
    auto next = add_delay(tnode->exec_msec, interval);
    // Most ticks need one increment; a single missed period needs two. Try only these
    // two candidates before the constant-time phase calculation. Their total advance
    // is less than 2^64, so a wrapped candidate is below the original due deadline and
    // cannot pass the comparison with now_msec. Check overflow explicitly in the slow path.
    if (next > now_msec) {
        tnode->exec_msec = next;
        return true;
    }
    next = add_delay(next, interval);
    if (next > now_msec) {
        tnode->exec_msec = next;
        return true;
    }
    return advance_overdue_timer(tnode, now_msec);
}

void Timer::select() {
    const int64_t now_msec = get_relative_msec();
    const uint64_t current_round = get_round();
    TimerNode *tnode = nullptr;
    bool ran_callback = false;

    swoole_trace_log(SW_TRACE_TIMER, "select begin: now_msec=%" PRId64 ", round=%" PRId64, now_msec, current_round);

    while (!heap_.empty()) {
        tnode = heap_.front().node;
        if (tnode->exec_msec > now_msec || (reactor_ && tnode->round == current_round)) {
            break;
        }

        do {
            _current_id = tnode->id;
            ON_SCOPE_EXIT {
                _current_id = -1;
            };
            if (!tnode->removed) {
                swoole_trace_log(SW_TRACE_TIMER,
                                 "execute callback [id=%" PRId64 ", exec_msec=%" PRId64 ", round=%" PRIu64
                                 ", exist=%zu]",
                                 tnode->id,
                                 tnode->exec_msec,
                                 tnode->round,
                                 count() - 1);
                tnode->callback(this, tnode);
                ran_callback = true;
            }
        } while (0);

        // persistent timer
        if (tnode->interval > 0 && !tnode->removed) {
            if (advance_timer_deadline(tnode, now_msec)) {
                tnode->exec_count++;
                update(tnode);
                continue;
            }
            // No representable future deadline remains; release through the ordinary expiry path.
        }

        heap_remove(tnode);
        map.erase(tnode->id);
        release_node(tnode);
        tnode = nullptr;
    }

    if (!tnode || heap_.empty()) {
        next_msec_ = -1;
        set(this, -1);
    } else {
        // Keep one snapshot for dispatch, but account for callback time before waiting again.
        const auto now = ran_callback ? get_relative_msec() : now_msec;
        next_msec_ = tnode->exec_msec > now ? tnode->exec_msec - now : SW_TIMER_MIN_MS;
        set(this, next_msec_);
    }
}
};  // namespace swoole
