#pragma once

#include "swoole_coroutine_socket.h"

#include <chrono>
#include <climits>

namespace swoole {
namespace coroutine {

// Socket::poll uses zero to inherit the direction's timeout. The completion
// backends take milliseconds and reserve zero for a non-suspending probe.
inline int poll_timeout_ms(const network::Socket &socket, EventType event, double timeout) {
    if (timeout == 0) {
        if (!Coroutine::get_current()) {
            return 0;
        }
        timeout = event == SW_EVENT_READ ? socket.read_timeout : socket.write_timeout;
    }
    if (timeout <= 0) {
        return -1;
    }
    if (timeout < SW_TIMER_MIN_SEC) {
        return 1;
    }
    return timeout >= INT_MAX / 1000.0 ? INT_MAX : static_cast<int>(timeout * 1000);
}

template <typename Buffer, typename Transfer, typename TimedTransfer>
ssize_t transfer_all(
    Socket &socket, Buffer *buffer, size_t length, double timeout, Transfer transfer, TimedTransfer timed_transfer) {
    using Clock = std::chrono::steady_clock;
    const auto start = timeout > 0 ? Clock::now() : Clock::time_point{};
    size_t transferred = 0;

    do {
        ssize_t n;
        if (transferred > 0 && timeout > 0) {
            const double remaining = timeout - std::chrono::duration<double>(Clock::now() - start).count();
            if (remaining <= 0) {
                socket.set_err(ETIMEDOUT);
                return transferred;
            }
            n = timed_transfer(buffer + transferred, length - transferred, remaining);
        } else {
            n = transfer(buffer + transferred, length - transferred);
        }
        if (n <= 0) {
            return transferred > 0 ? static_cast<ssize_t>(transferred) : n;
        }
        transferred += n;
    } while (transferred < length);

    return transferred;
}

}  // namespace coroutine
}  // namespace swoole
