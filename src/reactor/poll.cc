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

namespace swoole {
using network::Socket;

class ReactorPoll final : public ReactorImpl {
    std::unique_ptr<pollfd[]> events_;
    std::unique_ptr<Socket *[]> event_sockets_;
    int max_events_;
    int set_events() const;
    void handle_invalid_fd(swSocketFd fd, Socket *socket);

  public:
    ReactorPoll(Reactor *_reactor, int max_events);
    ~ReactorPoll() override = default;
    bool ready() override {
        return true;
    };
    int add(Socket *socket, int events) override;
    int set(Socket *socket, int events) override;
    int del(Socket *socket) override;
    int wait() override;
};

ReactorImpl *make_reactor_poll(Reactor *_reactor, int max_events) {
    return new ReactorPoll(_reactor, max_events);
}

ReactorPoll::ReactorPoll(Reactor *_reactor, int max_events)
    : ReactorImpl(_reactor),
      events_(new pollfd[max_events]),
      event_sockets_(new Socket *[max_events]),
      max_events_(max_events) {
    reactor_->max_event_num = max_events;
}

int ReactorPoll::set_events() const {
    const auto &sockets = reactor_->get_sockets();
    int count = 0;
    for (const auto &pair : sockets) {
        const auto _socket = pair.second;
        events_[count].fd = _socket->fd;
        events_[count].events = translate_events_to_poll(_socket->events);
        events_[count].revents = 0;
        event_sockets_[count] = _socket;
        count++;
    }
    return count;
}

int ReactorPoll::add(Socket *socket, const int events) {
    if (reactor_->_exists(socket)) {
        swoole_error_log(
            SW_LOG_WARNING,
            SW_ERROR_EVENT_ADD_FAILED,
            "[Reactor#%d] failed to add events[fd=%d, fd_type=%d, events=%d], the socket#%d is already exists",
            reactor_->id,
            socket->fd,
            socket->fd_type,
            events,
            socket->fd);
        swoole_print_backtrace_on_error();
        return SW_ERR;
    }

    if (reactor_->get_event_num() == static_cast<size_t>(max_events_)) {
        swoole_error_log(
            SW_LOG_WARNING, SW_ERROR_EVENT_ADD_FAILED, "too many sockets, the max events is %d", max_events_);
        swoole_print_backtrace_on_error();
        return SW_ERR;
    }

    swoole_trace("fd=%d, events=%d", socket->fd, events);
    reactor_->_add(socket, events);

    return SW_OK;
}

int ReactorPoll::set(Socket *socket, int events) {
    if (!reactor_->_exists(socket)) {
        swoole_error_log(
            SW_LOG_WARNING,
            SW_ERROR_SOCKET_NOT_EXISTS,
            "[Reactor#%d] failed to set events[fd=%d, fd_type=%d, events=%d], the socket#%d has already been removed",
            reactor_->id,
            socket->fd,
            socket->fd_type,
            events,
            socket->fd);
        swoole_print_backtrace_on_error();
        return SW_ERR;
    }

    swoole_trace("fd=%d, events=%d", socket->fd, events);
    reactor_->_set(socket, events);

    return SW_OK;
}

int ReactorPoll::del(Socket *socket) {
    if (socket->removed) {
        swoole_error_log(
            SW_LOG_WARNING,
            SW_ERROR_SOCKET_NOT_EXISTS,
            "[Reactor#%d] failed to delete events[fd=%d, fd_type=%d], the socket#%d has already been removed",
            reactor_->id,
            socket->fd,
            socket->fd_type,
            socket->fd);
        swoole_print_backtrace_on_error();
        return SW_ERR;
    }

    if (!reactor_->_exists(socket)) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_SOCKET_NOT_EXISTS,
                         "[Reactor#%d] failed to delete events[fd=%d, fd_type=%d], the socket#%d is not exists",
                         reactor_->id,
                         socket->fd,
                         socket->fd_type,
                         socket->fd);
        swoole_print_backtrace_on_error();
        return SW_ERR;
    }
    swoole_trace("fd=%d", socket->fd);
    reactor_->_del(socket);
    return SW_OK;
}

void ReactorPoll::handle_invalid_fd(swSocketFd fd, Socket *socket) {
    if (reactor_->get_socket(fd) != socket) {
        return;
    }

    socket->event_hup = 1;
    Event event{fd, static_cast<int16_t>(reactor_->id), socket->fd_type, socket};
    reactor_->trigger_close_event(&event);

    // POLLNVAL persists until removal. The handler may have registered another socket on this fd.
    if (reactor_->get_socket(fd) == socket) {
        del(socket);
    }
}

int ReactorPoll::wait() {
    Event event;
    ReactorHandler handler;

    reactor_->before_wait();

    while (reactor_->running) {
        reactor_->execute_begin_callback();
        if (sw_unlikely(reactor_->terminated)) {
            break;
        }
        const int event_num = set_events();
        int ret;
        ret = poll(events_.get(), event_num, reactor_->get_timeout_msec());
        if (ret < 0) {
            if (!reactor_->catch_error()) {
                swoole_sys_warning("[Reactor#%d] poll(nfds=%d, timeout=%d) failed",
                                   reactor_->id,
                                   event_num,
                                   reactor_->get_timeout_msec());
                break;
            }
        } else if (ret == 0) {
            reactor_->execute_end_callbacks(true);
            SW_REACTOR_CONTINUE;
        } else {
            for (int i = 0; i < event_num; i++) {
                if (events_[i].revents == 0) {
                    continue;
                }
                if (sw_unlikely(events_[i].revents & POLLNVAL)) {
                    handle_invalid_fd(events_[i].fd, event_sockets_[i]);
                    continue;
                }

                // An earlier handler may remove a socket and register a new one on the same fd, so dispatch the
                // socket this entry was built from rather than whichever socket now holds that fd.
                event.socket = event_sockets_[i];
                event.fd = events_[i].fd;
                event.reactor_id = reactor_->id;
                event.type = event.socket->fd_type;

                if (events_[i].revents & (POLLHUP | POLLERR)) {
                    event.socket->event_hup = 1;
                }
                swoole_trace("Event: fd=%d|reactor_id=%d|type=%d", event.fd, reactor_->id, event.type);
                // in
                if ((events_[i].revents & POLLIN) && !event.socket->removed) {
                    handler = reactor_->get_handler(event.type, SW_EVENT_READ);
                    ret = handler(reactor_, &event);
                    if (ret < 0) {
                        swoole_sys_warning("POLLIN handle failed. fd=%d", event.fd);
                        swoole_print_backtrace_on_error();
                    }
                }
                // out
                if ((events_[i].revents & POLLOUT) && !event.socket->removed) {
                    handler = reactor_->get_handler(event.type, SW_EVENT_WRITE);
                    ret = handler(reactor_, &event);
                    if (ret < 0) {
                        swoole_sys_warning("POLLOUT handle failed. fd=%d", event.fd);
                        swoole_print_backtrace_on_error();
                    }
                }
                // Read/write handlers already handle a simultaneous error or hangup.
                if ((events_[i].revents & (POLLHUP | POLLERR)) && !(events_[i].revents & (POLLIN | POLLOUT)) &&
                    !event.socket->removed) {
                    handler = reactor_->get_error_handler(event.type);
                    ret = handler(reactor_, &event);
                    if (ret < 0) {
                        swoole_sys_warning("POLLERR handle failed. fd=%d", event.fd);
                        swoole_print_backtrace_on_error();
                    }
                }
            }
        }
        reactor_->execute_end_callbacks(false);
        SW_REACTOR_CONTINUE;
    }
    return SW_OK;
}

}  // namespace swoole
