#pragma once

#include "swoole_coroutine_socket.h"
#include "swoole_util.h"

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

// Completion backends reject negative offsets before opening the file. An explicit
// length is a byte count, even when the requested range extends past EOF.
inline bool resolve_sendfile_length(Socket &socket, const File &file, int64_t offset, size_t &length) {
    const char *filename = file.get_path().c_str();
    if (!file.ready()) {
        socket.set_err(errno, std_string::format("open(%s) failed, %s", filename, strerror(errno)));
        return false;
    }

    FileStatus file_stat;
    if (!file.stat(&file_stat)) {
        socket.set_err(errno, std_string::format("fstat(%s) failed, %s", filename, strerror(errno)));
        return false;
    }
    if (sw_unlikely(offset >= file_stat.st_size)) {
        socket.set_err(EINVAL);
        return false;
    }
    if (length == 0) {
        length = static_cast<size_t>(file_stat.st_size - offset);
    }
    return true;
}

template <typename Send>
ssize_t sendfile_over_tls(network::Socket &socket, const File &file, int64_t &offset, size_t size, Send send) {
    char buf[SW_BUFFER_SIZE_BIG];
    size_t total = 0;

    while (total < size) {
        const ssize_t readn = SW_MIN(size - total, sizeof(buf));
        const ssize_t n = file.pread(buf, readn, offset);
        if (n <= 0) {
            swoole_sys_warning("pread() failed");
            break;
        }

        const ssize_t ret = send(buf, n);
        if (ret > 0) {
            offset += ret;
            total += ret;
            swoole_trace_log(SW_TRACE_REACTOR, "fd=%d, readn=%ld, n=%ld, ret=%ld", socket.get_fd(), readn, n, ret);
            continue;
        }
        if (ret == 0) {
            break;
        }
        switch (socket.catch_write_error(errno)) {
        case SW_ERROR:
            swoole_sys_warning("write() failed");
            return total;
        case SW_CLOSE:
            return total;
        default:
            break;
        }
    }

    return total;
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
