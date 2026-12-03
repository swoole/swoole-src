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

#include "swoole_socket.h"
#include "swoole_reactor.h"
#include "swoole_signal.h"

#ifdef HAVE_KQUEUE

#ifdef USE_KQUEUE_IDE_HELPER
#include "helper/kqueue.h"
#else
#include <sys/event.h>
#endif
#ifdef __NetBSD__
#include <sys/param.h>
#endif

namespace swoole {
using network::Socket;

class ReactorKqueue : public ReactorImpl {
    int epfd_;
    int event_max_;
    std::unique_ptr<struct kevent[]> events_;

    bool fetch_event(Event *event, void *udata, EventType interest) {
        auto *socket = static_cast<Socket *>(udata);
        // A previous handler may have changed the interests since this batch was fetched.
        if (socket->removed || !(interest == SW_EVENT_READ ? Reactor::isset_read_event(socket->events)
                                                           : Reactor::isset_write_event(socket->events))) {
            return false;
        }
        event->socket = socket;
        event->fd = socket->fd;
        event->type = socket->fd_type;
        event->reactor_id = reactor_->id;
        return true;
    }

    void del_once_socket(Socket *socket) {
        if ((socket->events & SW_EVENT_ONCE) && !socket->removed) {
            del(socket);
        }
    }

  public:
    ReactorKqueue(Reactor *reactor, int max_events);
    ~ReactorKqueue() override;
    bool ready() override;
    int add(Socket *socket, int events) override;
    int set(Socket *socket, int events) override;
    int del(Socket *socket) override;
    int wait() override;
};

ReactorImpl *make_reactor_kqueue(Reactor *_reactor, int max_events) {
    return new ReactorKqueue(_reactor, max_events);
}

ReactorKqueue::ReactorKqueue(Reactor *reactor, int max_events)
    : ReactorImpl(reactor), event_max_(max_events), events_(new struct kevent[max_events]) {
    epfd_ = kqueue();
    if (epfd_ < 0) {
        swoole_sys_warning("kqueue() failed");
        return;
    }
    // Unlike epoll_create1(), kqueue() has no flags argument on macOS.
    const int flags = fcntl(epfd_, F_GETFD);
    if (flags < 0 || fcntl(epfd_, F_SETFD, flags | FD_CLOEXEC) < 0) {
        const int error = errno;
        close(epfd_);
        epfd_ = -1;
        errno = error;
        swoole_sys_warning("fcntl(kqueue, FD_CLOEXEC) failed");
        return;
    }

    reactor_->max_event_num = max_events;
    reactor_->native_handle = epfd_;
}

bool ReactorKqueue::ready() {
    return epfd_ >= 0;
}

ReactorKqueue::~ReactorKqueue() {
    if (epfd_ >= 0) {
        close(epfd_);
    }
}

int ReactorKqueue::add(Socket *socket, int events) {
    struct kevent changelist[2];
    int n = 0;

    int fd = socket->fd;

#if !defined(__NetBSD__) || (defined(__NetBSD__) && __NetBSD_Version__ >= 1000000000)
    auto sobj = socket;
#else
    auto sobj = reinterpret_cast<intptr_t>(socket);
#endif

    if (Reactor::isset_read_event(events)) {
        int fflags = 0;
#ifdef NOTE_EOF
        fflags = NOTE_EOF;
#endif
        EV_SET(&changelist[n++], fd, EVFILT_READ, EV_ADD, fflags, 0, sobj);
    }

    if (Reactor::isset_write_event(events)) {
        EV_SET(&changelist[n++], fd, EVFILT_WRITE, EV_ADD, 0, 0, sobj);
    }

    if (n > 0 && ::kevent(epfd_, changelist, n, nullptr, 0, nullptr) < 0) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_EVENT_ADD_FAILED,
                         "add events[fd=%d, reactor_id=%d, type=%d, events=%d] failed",
                         fd,
                         reactor_->id,
                         socket->fd_type,
                         events);
        swoole_print_backtrace_on_error();
        return SW_ERR;
    }

    reactor_->_add(socket, events);
    swoole_trace_log(SW_TRACE_EVENT, "[THREAD #%d]epfd=%d, fd=%d, events=%d", SwooleTG.id, epfd_, fd, socket->events);

    return SW_OK;
}

int ReactorKqueue::set(Socket *socket, int events) {
    struct kevent changelist[2];
    int n = 0;

    int fd = socket->fd;
    const int old_events = socket->events;

#if !defined(__NetBSD__) || (defined(__NetBSD__) && __NetBSD_Version__ >= 1000000000)
    auto sobj = socket;
#else
    auto sobj = reinterpret_cast<intptr_t>(socket);
#endif

    const bool read = Reactor::isset_read_event(events);
    const bool write = Reactor::isset_write_event(events);
    if (read != Reactor::isset_read_event(old_events)) {
        int fflags = 0;
#ifdef NOTE_EOF
        fflags = NOTE_EOF;
#endif
        EV_SET(&changelist[n++], fd, EVFILT_READ, read ? EV_ADD : EV_DELETE, fflags, 0, sobj);
    }

    if (write != Reactor::isset_write_event(old_events)) {
        EV_SET(&changelist[n++], fd, EVFILT_WRITE, write ? EV_ADD : EV_DELETE, 0, 0, sobj);
    }

    // When switching filters, add the new one first so a failed add leaves the old filter in place.
    if (n == 2 && changelist[0].flags == EV_DELETE && changelist[1].flags == EV_ADD) {
        std::swap(changelist[0], changelist[1]);
    }
    for (int i = 0; i < n; ++i) {
        if (::kevent(epfd_, &changelist[i], 1, nullptr, 0, nullptr) == 0) {
            continue;
        }
        const int error = errno;
        if (i == 1) {
            // Restore the first filter if the second change fails.
            auto rollback = changelist[0];
            const bool added = rollback.flags == EV_ADD;
            rollback.flags = added ? EV_DELETE : EV_ADD;
            if (::kevent(epfd_, &rollback, 1, nullptr, 0, nullptr) < 0) {
                const int interest = rollback.filter == EVFILT_READ ? SW_EVENT_READ : SW_EVENT_WRITE;
                const int current = Reactor::isset_read_event(old_events) ? old_events | SW_EVENT_READ : old_events;
                reactor_->_set(socket, added ? current | interest : current & ~interest);
                swoole_sys_warning("kqueue->set(%d) failed to restore its previous filters", fd);
            }
        }
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_EVENT_UPDATE_FAILED, "kqueue->set(%d, events=%d) failed", fd, events);
        swoole_print_backtrace_on_error();
        errno = error;
        return SW_ERR;
    }

    reactor_->_set(socket, events);
    swoole_trace_log(SW_TRACE_EVENT, "[THREAD #%d]epfd=%d, fd=%d, events=%d", SwooleTG.id, epfd_, fd, socket->events);

    return SW_OK;
}

int ReactorKqueue::del(Socket *socket) {
    struct kevent changelist[2];
    int n = 0;
    int fd = socket->fd;

#if !defined(__NetBSD__) || (defined(__NetBSD__) && __NetBSD_Version__ >= 1000000000)
    auto sobj = socket;
#else
    auto sobj = reinterpret_cast<intptr_t>(socket);
#endif

    if (socket->removed) {
        swoole_error_log(
            SW_LOG_WARNING, SW_ERROR_EVENT_REMOVE_FAILED, "failed to delete event[%d], has been removed", socket->fd);
        swoole_print_backtrace_on_error();
        return SW_ERR;
    }

    if (Reactor::isset_read_event(socket->events)) {
        EV_SET(&changelist[n++], fd, EVFILT_READ, EV_DELETE, 0, 0, sobj);
    }

    if (socket->events & SW_EVENT_WRITE) {
        EV_SET(&changelist[n++], fd, EVFILT_WRITE, EV_DELETE, 0, 0, sobj);
    }

    if (n > 0 && ::kevent(epfd_, changelist, n, nullptr, 0, nullptr) < 0) {
        after_removal_failure(socket);
        if (errno != EBADF && errno != ENOENT) {
            return SW_ERR;
        }
    }

    reactor_->_del(socket);
    swoole_trace_log(SW_TRACE_EVENT, "[THREAD #%d]epfd=%d, fd=%d", SwooleTG.id, epfd_, fd);

    return SW_OK;
}

int ReactorKqueue::wait() {
    Event event;
    ReactorHandler handler;

    int i, n;
    struct timespec t = {};
    struct timespec *t_ptr;

    reactor_->before_wait();

    while (reactor_->running) {
        reactor_->execute_begin_callback();
        if (sw_unlikely(reactor_->terminated)) {
            break;
        }

        if (reactor_->defer_tasks) {
            t.tv_sec = 0;
            t.tv_nsec = 0;
            t_ptr = &t;
        } else if (reactor_->timeout_msec > 0) {
            t.tv_sec = reactor_->timeout_msec / 1000;
            t.tv_nsec = (reactor_->timeout_msec - t.tv_sec * 1000) * 1000 * 1000;
            t_ptr = &t;
        } else {
            t_ptr = nullptr;
        }

        n = ::kevent(epfd_, nullptr, 0, events_.get(), event_max_, t_ptr);
        if (n < 0) {
            if (!reactor_->catch_error()) {
                swoole_sys_warning("kevent(epfd=%d) failed ", epfd_);
                return SW_ERR;
            } else {
                goto _continue;
            }
        } else if (n == 0) {
            reactor_->execute_end_callbacks(true);
            SW_REACTOR_CONTINUE;
        }

        swoole_trace_log(SW_TRACE_EVENT, "n %d events", n);

        for (i = 0; i < n; i++) {
            struct kevent *kevent = &events_[i];
            void *udata = (void *) kevent->udata;
            if (!udata) {
                continue;
            }
            switch (kevent->filter) {
            case EVFILT_READ:
            case EVFILT_WRITE: {
                const auto interest = kevent->filter == EVFILT_READ ? SW_EVENT_READ : SW_EVENT_WRITE;
                if (fetch_event(&event, udata, interest)) {
                    handler = reactor_->get_handler(event.type, interest);
                    if (sw_unlikely(handler(reactor_, &event) < 0)) {
                        swoole_sys_warning("kqueue event %s socket#%d handler failed",
                                           kevent->filter == EVFILT_READ ? "read" : "write",
                                           event.fd);
                        swoole_print_backtrace_on_error();
                    }
                    del_once_socket(event.socket);
                }
                break;
            }
            case EVFILT_SIGNAL: {
                Signal *signal_data = (Signal *) udata;
                if (signal_data->activated) {
                    if (signal_data->handler) {
                        if (sw_likely(signal_data->handler != SIG_IGN)) {
                            signal_data->handler(signal_data->signo);
                        }
                    } else {
                        swoole_error_log(SW_LOG_WARNING,
                                         SW_ERROR_UNREGISTERED_SIGNAL,
                                         SW_UNREGISTERED_SIGNAL_FMT,
                                         swoole_signal_to_str(signal_data->signo));
                    }
                }
                break;
            }
            default:
                swoole_error_log(
                    SW_LOG_WARNING, SW_ERROR_EVENT_UNKNOWN_DATA, "unknown event filter[%d]", kevent->filter);
                break;
            }
        }

    _continue:
        reactor_->execute_end_callbacks(false);
        SW_REACTOR_CONTINUE;
    }
    return 0;
}
}  // namespace swoole
#endif
