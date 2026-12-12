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

#include "swoole_socket.h"

#include <array>
#include <list>
#include <memory>
#include <unordered_map>
#include <utility>

namespace swoole {

struct DeferCallback {
    Callback callback;
    void *data;
    // Releases `data` when the reactor is destroyed with the task still installed.
    Cleanup discard;

    void reset() {
        callback = nullptr;
        auto old_data = std::exchange(data, nullptr);
        auto old_discard = std::exchange(discard, nullptr);
        if (old_discard && old_data) {
            old_discard(old_data);
        }
    }
};

class Reactor;

class ReactorImpl {
  protected:
    Reactor *reactor_;

  public:
    explicit ReactorImpl(Reactor *_reactor) {
        reactor_ = _reactor;
    }
    void after_removal_failure(const network::Socket *_socket) const;
    virtual ~ReactorImpl() = default;
    virtual bool ready() = 0;
    virtual int add(network::Socket *socket, int events) = 0;
    virtual int set(network::Socket *socket, int events) = 0;
    virtual int del(network::Socket *socket) = 0;
    virtual int wait() = 0;
};

class CallbackManager {
  public:
    class Task {
        Callback callback_;
        void *data_;
        Cleanup discard_;

      public:
        Task(Callback &&callback, void *data, Cleanup discard)
            : callback_(std::move(callback)), data_(data), discard_(discard) {}
        Task(Task &&other) noexcept
            : callback_(std::move(other.callback_)),
              data_(std::exchange(other.data_, nullptr)),
              discard_(std::exchange(other.discard_, nullptr)) {}
        Task(const Task &) = delete;
        Task &operator=(const Task &) = delete;
        ~Task() {
            if (discard_) {
                discard_(data_);
            }
        }
        void execute() {
            // Once execution starts, the callback owns the data and is responsible for its cleanup.
            discard_ = nullptr;
            callback_(data_);
        }
    };

    using TaskList = std::list<Task>;
    CallbackManager() = default;
    CallbackManager(const CallbackManager &) = delete;
    CallbackManager &operator=(const CallbackManager &) = delete;

    void append(Callback fn, void *private_data, Cleanup discard = nullptr) {
        list_.emplace_back(std::move(fn), private_data, discard);
    }
    void prepend(Callback fn, void *private_data, Cleanup discard = nullptr) {
        list_.emplace_front(std::move(fn), private_data, discard);
    }
    void prepend(CallbackManager &callbacks) {
        list_.splice(list_.begin(), callbacks.list_);
    }
    bool empty() const noexcept {
        return list_.empty();
    }
    void remove(const TaskList::iterator iter) {
        list_.erase(iter);
    }
    // Tasks run in list order, including those added by the callbacks. A callback may destroy this manager,
    // then the remaining tasks are dropped and nothing of it is accessed afterwards.
    void execute() {
        struct Guard {
            CallbackManager *self;
            bool *outer;
            bool destroyed = false;
            ~Guard() {
                if (!destroyed) {
                    // also on exceptions, the flag must not dangle
                    self->destroyed_ = outer;
                } else if (outer) {
                    // let an enclosing execute() of this manager know as well
                    *outer = true;
                }
            }
        } guard{this, destroyed_};
        destroyed_ = &guard.destroyed;
        while (!list_.empty()) {
            // relink the node instead of moving the task, no allocation or std::function move
            TaskList running;
            running.splice(running.begin(), list_, list_.begin());
            running.front().execute();
            if (guard.destroyed) {
                return;
            }
        }
    }
    ~CallbackManager() {
        if (destroyed_) {
            *destroyed_ = true;
        }
    }

  protected:
    TaskList list_;
    bool *destroyed_ = nullptr;
};

class Reactor {
  public:
    enum Type {
        TYPE_AUTO,
        TYPE_EPOLL,
        TYPE_KQUEUE,
        TYPE_POLL,
        TYPE_IOCP,
    };

    enum EndCallback {
        // Collect the rest of an IOCP completion batch before timers or deferred consumers inspect readiness.
        PRIORITY_IOCP_COMPLETION = 0,
        PRIORITY_TIMER,
        PRIORITY_DEFER_TASK,
        PRIORITY_IDLE_TASK,
        PRIORITY_SIGNAL_CALLBACK,
        PRIORITY_TRY_EXIT,
        PRIORITY_MALLOC_TRIM,
        PRIORITY_WORKER_CALLBACK,
        PRIORITY_IOCP_WAKEUP,
        /**
         * PRIORITY_IOURING_SUBMIT must be the last one, as other callback functions might allocate new SQEs.
         * It is essential to ensure that the SQE is submitted before the next event loop iteration and before the
         * epoll_wait() call.
         */
        PRIORITY_IOURING_SUBMIT,
    };

    enum ExitCondition {
        EXIT_CONDITION_TIMER = 0,
        EXIT_CONDITION_DEFER_TASK,
        EXIT_CONDITION_WAIT_PID,
        EXIT_CONDITION_CO_SIGNAL_LISTENER,
        EXIT_CONDITION_SIGNAL_LISTENER,
        EXIT_CONDITION_AIO_TASK,
        EXIT_CONDITION_SIGNALFD,
        EXIT_CONDITION_SERVER_TASK,
        EXIT_CONDITION_USER_BEFORE_DEFAULT,
        EXIT_CONDITION_FORCED_TERMINATION,  // Deprecated.
        EXIT_CONDITION_IOURING,
        EXIT_CONDITION_IOCP,
        EXIT_CONDITION_DEFAULT,
        EXIT_CONDITION_USER_AFTER_DEFAULT,
    };

    Type type_;
    void *ptr = nullptr;
    int native_handle = -1;
    uint32_t max_event_num = 0;

    bool ready_ = false;
    bool running = false;
    bool start = false;
    bool once = false;
    bool wait_exit = false;
    bool destroyed = false;
    // A terminal stop: later wait() calls and coroutine resumes must not restart this reactor.
    // running only controls the current wait(); wait_exit enables normal exit-condition checks.
    bool terminated = false;
    bool timed_out = false;

    /**
     * reactor->wait timeout (millisecond) or -1
     */
    int32_t timeout_msec = 0;

    uint16_t id = 0;

    uint32_t max_socket = 0;

#ifdef SW_USE_MALLOC_TRIM
    time_t last_malloc_trim_time = 0;
#endif

    ReactorHandler read_handler[SW_MAX_FDTYPE] = {};
    ReactorHandler write_handler[SW_MAX_FDTYPE] = {};
    ReactorHandler error_handler[SW_MAX_FDTYPE] = {};

    ReactorHandler default_write_handler = nullptr;
    ReactorHandler default_error_handler = nullptr;

    int add(network::Socket *socket, int events) const {
        return impl->add(socket, events);
    }

    int set(network::Socket *socket, int events) const {
        return impl->set(socket, events);
    }

    int del(network::Socket *socket) const {
        return impl->del(socket);
    }

    int wait() const;

    CallbackManager *defer_tasks = nullptr;
    CallbackManager destroy_callbacks;

    DeferCallback idle_task;
    DeferCallback future_task;

#ifdef SW_USE_IOURING
    std::function<void(Reactor *)> iouring_interrupt_handler;
#endif

    ssize_t (*write)(Reactor *reactor, network::Socket *socket, const void *buf, size_t n) = nullptr;
    ssize_t (*writev)(Reactor *reactor, network::Socket *socket, const iovec *iov, size_t iovcnt) = nullptr;
    int (*close)(Reactor *reactor, network::Socket *socket) = nullptr;

  private:
    std::unique_ptr<ReactorImpl> impl;
    uint64_t round_ = 0;
    mutable bool waiting_ = false;
    // Owner thread only. Worker shutdown may set destroyed before deletion; this flag is set
    // only at destructor entry, before any cleanup callback can reenter the event wrappers.
    bool destroying_ = false;
    // Internal priorities are dense array indexes. Slots never move when a callback registers
    // or removes another priority, including lazy Timer/IOCP registration during dispatch.
    // An empty function denotes an unregistered slot.
    std::array<std::function<void(Reactor *)>, PRIORITY_IOURING_SUBMIT + 1> end_callbacks;
    std::array<std::function<bool(Reactor *, size_t &)>, EXIT_CONDITION_USER_AFTER_DEFAULT + 1> exit_conditions;
    std::unordered_map<swSocketFd, network::Socket *> sockets_;
    void discard_defer_tasks();

  public:
    explicit Reactor(int max_event = SW_REACTOR_MAXEVENTS, Type _type = TYPE_AUTO);
    ~Reactor();
    uint64_t get_round() const {
        return round_;
    }
    bool is_waiting() const {
        return waiting_;
    }
    bool is_destroying() const {
        return destroying_;
    }
    bool if_exit();
    void defer(const Callback &cb, void *data = nullptr);
    // On successful enqueue, discard owns data if the task is dropped before execution; it must not throw.
    void defer(const Callback &cb, void *data, Cleanup discard);
    void set_end_callback(EndCallback _id, const std::function<void(Reactor *)> &fn);
    void erase_end_callback(EndCallback _id);
    void set_exit_condition(ExitCondition _id, const std::function<bool(Reactor *, size_t &)> &fn);
    void set_handler(int fd_type, int event, ReactorHandler handler);
    bool isset_handler(int fd_type, int event) const;
    void add_destroy_callback(const Callback &cb, void *data = nullptr);
    void execute_begin_callback() const;
    void execute_end_callbacks(bool _timed_out = false);
    void execute_defer_tasks();
    // A nonnegative timeout bounds the entire drain, rather than each individual poll.
    void drain_write_buffer(network::Socket *socket, int timeout_msec = -1);

    bool ready() const {
        return ready_;
    }

    bool is_running() const {
        return running;
    }

    size_t remove_exit_condition(const ExitCondition _id) {
        const bool registered = static_cast<bool>(exit_conditions[_id]);
        exit_conditions[_id] = nullptr;
        return registered;
    }

    bool isset_exit_condition(const ExitCondition _id) {
        return static_cast<bool>(exit_conditions[_id]);
    }

    int add_event(network::Socket *_socket, EventType event_type) const {
        if (!(_socket->events & event_type)) {
            return set(_socket, _socket->events | event_type);
        }
        return SW_OK;
    }

    int del_event(network::Socket *_socket, EventType event_type) const {
        if (_socket->events & event_type) {
            return set(_socket, _socket->events & (~event_type));
        }
        return SW_OK;
    }

    int remove_read_event(network::Socket *_socket) const {
        if (_socket->events & SW_EVENT_WRITE) {
            return set(_socket, _socket->events & ~SW_EVENT_READ);
        } else {
            return del(_socket);
        }
    }

    int remove_write_event(network::Socket *_socket) const {
        if (_socket->events & SW_EVENT_READ) {
            return set(_socket, _socket->events & ~SW_EVENT_WRITE);
        } else {
            return del(_socket);
        }
    }

    int add_read_event(network::Socket *_socket) const {
        if (_socket->events & SW_EVENT_WRITE) {
            return set(_socket, _socket->events | SW_EVENT_READ);
        } else {
            return add(_socket, SW_EVENT_READ);
        }
    }

    int add_write_event(network::Socket *_socket) const {
        if (_socket->events & SW_EVENT_READ) {
            return set(_socket, _socket->events | SW_EVENT_WRITE);
        } else {
            return add(_socket, SW_EVENT_WRITE);
        }
    }

    bool exists(const network::Socket *_socket) const {
        return !_socket->removed && _socket->events;
    }

    bool exists(swSocketFd fd) const {
        return sockets_.find(fd) != sockets_.end();
    }

    int get_timeout_msec() const {
        return defer_tasks == nullptr ? timeout_msec : 0;
    }

    void set_timeout_msec(int mesc) {
        timeout_msec = mesc;
    }

    size_t get_event_num() const {
        return sockets_.size();
    }

    const std::unordered_map<swSocketFd, network::Socket *> &get_sockets() {
        return sockets_;
    }

    network::Socket *get_socket(swSocketFd fd) const {
        auto i = sockets_.find(fd);
        if (i == sockets_.end()) {
            return nullptr;
        }
        return i->second;
    }

    void foreach_socket(const std::function<void(swSocketFd, network::Socket *)> &callback) const {
        for (auto &kv : sockets_) {
            callback(kv.first, kv.second);
        }
    }

    ReactorHandler get_handler(const FdType fd_type, const EventType event) const {
        switch (event) {
        case SW_EVENT_READ:
            return read_handler[fd_type];
        case SW_EVENT_WRITE:
            return write_handler[fd_type] ? write_handler[fd_type] : default_write_handler;
        case SW_EVENT_ERROR:
            return error_handler[fd_type] ? error_handler[fd_type] : default_error_handler;
        default:
            abort();
        }
    }

    ReactorHandler get_error_handler(const FdType fd_type) const {
        ReactorHandler handler = get_handler(fd_type, SW_EVENT_ERROR);
        // error callback is not set, try to use readable or writable callback
        if (handler == nullptr) {
            handler = get_handler(fd_type, SW_EVENT_READ);
            if (handler == nullptr) {
                handler = get_handler(fd_type, SW_EVENT_WRITE);
            }
        }
        return handler;
    }

    void before_wait() {
        start = true;
        // Startup callbacks may already have requested VM termination. Do not restart that loop.
        running = !terminated;
        if (timeout_msec == 0) {
            timeout_msec = -1;
        }
    }

    int trigger_close_event(Event *event) {
        // Do not use get_error_handler(): its fallback to the write handler would re-enter the failing writer.
        auto handler = get_handler(event->socket->fd_type, SW_EVENT_ERROR);
        if (sw_likely(handler)) {
            return handler(this, event);
        }
        // Nobody registered a way to release this fd type. Stop watching the failed socket, so that it is not
        // polled again, and leave its ownership to the creator.
        if (!event->socket->removed) {
            del(event->socket);
        }
        return SW_ERR;
    }

    void set_wait_exit(const bool enable) {
        wait_exit = enable;
    }

    void _add(network::Socket *_socket, const int events) {
        _socket->events = events;
        _socket->removed = 0;
        sockets_[_socket->fd] = _socket;
    }

    void _set(network::Socket *_socket, const int events) {
        _socket->events = events;
    }

    bool _exists(const network::Socket *_socket) {
        return sockets_.find(_socket->fd) != sockets_.end();
    }

    void _del(network::Socket *_socket) {
        _socket->events = 0;
        _socket->removed = 1;
        sockets_.erase(_socket->fd);
    }

    bool catch_error() const {
        switch (errno) {
        case EINTR:
            return true;
        default:
            break;
        }
        return false;
    }

    static ssize_t _write(Reactor *reactor, network::Socket *socket, const void *buf, size_t n);
    static ssize_t _writev(Reactor *reactor, network::Socket *socket, const iovec *iov, size_t iovcnt);
    static int _close(Reactor *reactor, network::Socket *socket);
    static int _writable_callback(Reactor *reactor, Event *ev);
    static ssize_t write_func(const Reactor *reactor,
                              network::Socket *socket,
                              size_t _len,
                              const std::function<ssize_t()> &send_fn,
                              const std::function<void(Buffer *buffer)> &append_fn);

    static bool isset_read_event(const int events) {
        return (events < SW_EVENT_DEAULT) || (events & SW_EVENT_READ);
    }

    static bool isset_write_event(const int events) {
        return events & SW_EVENT_WRITE;
    }

    static bool isset_error_event(const int events) {
        return events & SW_EVENT_ERROR;
    }
};

int16_t translate_events_to_poll(int events);
int translate_events_from_poll(int16_t events);
}  // namespace swoole

#define SW_REACTOR_CONTINUE                                                                                            \
    if (reactor_->once) {                                                                                              \
        break;                                                                                                         \
    } else {                                                                                                           \
        continue;                                                                                                      \
    }
