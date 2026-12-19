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

#include "swoole_coroutine_channel.h"

namespace swoole {
namespace coroutine {

ChannelBase::TimeoutMessage::~TimeoutMessage() {
    if (timer) {
        swoole_timer_del(timer);
    }
}

// Each blocked operation owns its queue links on the suspended coroutine's stack.
struct ChannelBase::Waiter : TimeoutMessage {
    Waiter *prev = nullptr;
    Waiter *next = nullptr;

    Waiter(ChannelBase *channel, Opcode opcode, Coroutine *coroutine) : TimeoutMessage(channel, opcode, coroutine) {
        auto &q = queue();
        prev = q.tail;
        if (prev) {
            prev->next = this;
        } else {
            q.head = this;
        }
        q.tail = this;
        ++q.count;
    }

    ~Waiter() {
        // Suspension can throw before a notification removes us.
        if (chan) {
            unlink();
        }
    }

    bool resume() {
        if (sw_unlikely(!chan)) {
            // Reactor termination can suppress a previous resume after unlinking.
            return false;
        }
        // The resumed coroutine may reenter the channel or destroy this waiter.
        unlink();
        co->resume();
        return true;
    }

  private:
    WaitQueue &queue() const {
        return type == PRODUCER ? chan->producer_queue : chan->consumer_queue;
    }

    void unlink() {
        auto &q = queue();
        if (prev) {
            prev->next = next;
        } else {
            q.head = next;
        }
        if (next) {
            next->prev = prev;
        } else {
            q.tail = prev;
        }
        --q.count;
        chan = nullptr;
    }
};

ChannelBase::~ChannelBase() {
    if (sw_unlikely(producer_num() != 0)) {
        log_discarded("producers", producer_num());
    }
    if (sw_unlikely(consumer_num() != 0)) {
        log_discarded("consumers", consumer_num());
    }
}

void ChannelBase::timer_callback(Timer *timer, TimerNode *tnode) {
    auto *waiter = static_cast<Waiter *>(tnode->data);
    waiter->error = true;
    waiter->timer = nullptr;
    waiter->resume();
}

void ChannelBase::log_discarded(const char *type, size_t count) {
    swoole_set_last_error(SW_ERROR_CO_HAS_BEEN_DISCARDED);
    if (sw_unlikely(SW_LOG_WARNING >= swoole_get_log_level() &&
                    !swoole_is_ignored_error(SW_ERROR_CO_HAS_BEEN_DISCARDED))) {
        size_t len = sw_snprintf(sw_error,
                                 SW_ERROR_MSG_SIZE,
                                 "Channel::~Channel() (ERRNO %d): channel is destroyed, %zu %s will be discarded",
                                 SW_ERROR_CO_HAS_BEEN_DISCARDED,
                                 count,
                                 type);
        sw_logger()->put(SW_LOG_WARNING, sw_error, len);
    }
}

bool ChannelBase::wait(Opcode type, Coroutine *co, double timeout) {
    Waiter waiter(this, type, co);
    if (timeout > 0) {
        waiter.timer = swoole_timer_add(timeout, false, timer_callback, &waiter);
    }
    Coroutine::CancelFunc cancel_fn = [&waiter](Coroutine *) { return waiter.resume(); };
    swoole_trace_log(SW_TRACE_CHANNEL, "%s cid=%" PRId64, type == PRODUCER ? "producer" : "consumer", co->get_cid());
    co->yield(&cancel_fn);

    if (sw_unlikely(co->is_canceled())) {
        error_ = ERROR_CANCELED;
        return false;
    }
    if (sw_unlikely(waiter.error)) {
        error_ = ERROR_TIMEOUT;
        return false;
    }
    return true;
}

bool ChannelBase::wait_pop(bool empty, double timeout) {
    auto *co = Coroutine::get_current_safe();
    if (sw_unlikely(closed && empty)) {
        error_ = ERROR_CLOSED;
        return false;
    }
    if (empty || consumer_queue.head) {
        return wait(CONSUMER, co, timeout);
    }
    return true;
}

bool ChannelBase::wait_push(bool full, double timeout) {
    auto *co = Coroutine::get_current_safe();
    if (sw_unlikely(closed)) {
        error_ = ERROR_CLOSED;
        return false;
    }
    if (full || producer_queue.head) {
        if (!wait(PRODUCER, co, timeout)) {
            return false;
        }
        if (sw_unlikely(closed)) {
            error_ = ERROR_CLOSED;
            return false;
        }
    }
    return true;
}

void ChannelBase::notify_consumer() {
    if (auto *waiter = consumer_queue.head) {
        swoole_trace_log(SW_TRACE_CHANNEL, "resume consumer cid=%" PRId64, waiter->co->get_cid());
        waiter->resume();
    }
}

void ChannelBase::notify_producer() {
    if (auto *waiter = producer_queue.head) {
        swoole_trace_log(SW_TRACE_CHANNEL, "resume producer cid=%" PRId64, waiter->co->get_cid());
        waiter->resume();
    }
}

bool ChannelBase::close() {
    if (sw_unlikely(closed)) {
        return false;
    }
    swoole_trace_log(SW_TRACE_CHANNEL, "channel closed");
    closed = true;
    while (producer_queue.head) {
        notify_producer();
    }
    while (consumer_queue.head) {
        notify_consumer();
    }
    return true;
}

}  // namespace coroutine
}  // namespace swoole
