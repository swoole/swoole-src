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
  |         Twosee  <twose@qq.com>                                       |
  +----------------------------------------------------------------------+
*/

#pragma once

#include "swoole_coroutine.h"

#include <array>
#include <memory>
#include <type_traits>
#include <utility>

namespace swoole {
namespace coroutine {
//-------------------------------------------------------------------------------
class ChannelBase {
  public:
    enum Opcode {
        PRODUCER = 1,
        CONSUMER = 2,
    };

    enum ErrorCode {
        ERROR_OK = 0,
        ERROR_TIMEOUT = -1,
        ERROR_CLOSED = -2,
        ERROR_CANCELED = -3,
    };

    struct TimeoutMessage {
        TimeoutMessage(ChannelBase *channel, Opcode opcode, Coroutine *coroutine)
            : chan(channel), co(coroutine), timer(nullptr), type(opcode), error(false) {}
        TimeoutMessage(const TimeoutMessage &) = delete;
        TimeoutMessage &operator=(const TimeoutMessage &) = delete;
        ~TimeoutMessage();

        ChannelBase *chan;
        Coroutine *co;
        TimerNode *timer;
        Opcode type;
        bool error;
    };

    explicit ChannelBase(size_t _capacity = 1) : capacity(_capacity == 0 ? 1 : _capacity) {}

    ~ChannelBase();

    bool is_closed() const {
        return closed;
    }

    bool close();

    bool wait_pop(bool empty, double timeout = -1) {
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

    bool wait_push(bool full, double timeout = -1) {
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

    size_t consumer_num() const {
        return consumer_queue.count;
    }

    size_t producer_num() const {
        return producer_queue.count;
    }

    int get_error() const {
        return error_;
    }

  protected:
    void notify_consumer() {
        if (consumer_queue.head) {
            notify(consumer_queue.head);
        }
    }

    void notify_producer() {
        if (producer_queue.head) {
            notify(producer_queue.head);
        }
    }

    size_t capacity = 1;
    bool closed = false;
    int error_ = 0;

  private:
    struct Waiter;
    struct WaitQueue {
        Waiter *head = nullptr;
        Waiter *tail = nullptr;
        size_t count = 0;
    };

    WaitQueue producer_queue;
    WaitQueue consumer_queue;

    bool wait(Opcode type, Coroutine *co, double timeout);
    static void notify(Waiter *waiter);
    static void timer_callback(Timer *timer, TimerNode *tnode);
    static void log_discarded(const char *type, size_t count);
};

template <typename T>
class ChannelImpl : public ChannelBase {
  public:
    explicit ChannelImpl(size_t _capacity = 1)
        : ChannelBase(_capacity), data_queue(inline_slot && capacity == 1 ? nullptr : new T[capacity]) {
        if ((capacity & (capacity - 1)) == 0) {
            mask_ = capacity - 1;
        }
    }

    bool pop(T *data, double timeout = -1) {
        if (sw_unlikely(!wait_pop(is_empty(), timeout))) {
            return false;
        }
        if (sw_unlikely(!pop_data(data))) {
            if (closed) {
                error_ = ERROR_CLOSED;
            }
            return false;
        }
        notify_producer();
        return true;
    }

    bool push(T data, double timeout = -1) {
        if (sw_unlikely(!ChannelBase::wait_push(is_full(), timeout))) {
            return false;
        }
        return push_data(std::move(data));
    }

    bool wait_push(double timeout = -1) {
        return ChannelBase::wait_push(is_full(), timeout);
    }

    bool push_data(T data) {
        return push_data_with([&data](T &dest) { dest = std::move(data); });
    }

    // Initialize the reserved slot before publishing it. The writer must not yield or reenter the channel.
    template <typename Writer>
    bool push_data_with(Writer write) {
        if (sw_unlikely(is_full())) {
            error_ = ERROR_TIMEOUT;
            return false;
        }
        write(slot(tail_));
        tail_ = next(tail_);
        count_++;
        swoole_trace_log(SW_TRACE_CHANNEL, "push data to channel, count=%ld", length());
        notify_consumer();
        return true;
    }

    bool is_empty() const {
        return count_ == 0;
    }

    bool is_full() const {
        return count_ == capacity;
    }

    size_t length() const {
        return count_;
    }

    bool pop_data(T *data) {
        if (sw_unlikely(count_ == 0)) {
            return false;
        }
        *data = std::move(slot(head_));
        head_ = next(head_);
        count_--;
        return true;
    }

  protected:
    size_t next(size_t offset) const {
        return mask_ ? (offset + 1) & mask_ : (++offset == capacity ? 0 : offset);
    }

    // Keep small trivial values (including pointers and PHP zvals) in the channel for capacity one.
    static constexpr bool inline_slot = std::is_trivial<T>::value && sizeof(T) <= 16;

    T &slot(size_t offset) {
        return inline_slot && !data_queue ? single_[0] : data_queue[offset];
    }

    std::array<T, inline_slot ? 1 : 0> single_{};
    std::unique_ptr<T[]> data_queue;
    size_t head_ = 0;
    size_t tail_ = 0;
    size_t count_ = 0;
    size_t mask_ = 0;
};

class Channel : public ChannelImpl<void *> {
  public:
    using ChannelImpl<void *>::ChannelImpl;

    void *pop(double timeout = -1) {
        void *data = nullptr;
        return ChannelImpl<void *>::pop(&data, timeout) ? data : nullptr;
    }

    void *pop_data() {
        void *data = nullptr;
        return ChannelImpl<void *>::pop_data(&data) ? data : nullptr;
    }
};
//-------------------------------------------------------------------------------
}  // namespace coroutine
}  // namespace swoole
