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

#include "swoole_process_pool.h"
#include "swoole_util.h"

#include <cstring>
#include <fcntl.h>

#include <string>
#include <chrono>  // NOLINT [build/c++11]

namespace swoole {

std::string Logger::get_pretty_name(const std::string &pretty_function, bool strip) {
    const size_t brackets = pretty_function.find_first_of('(');
    if (brackets == std::string::npos) {
        return pretty_function;
    }

    const size_t begin = pretty_function.substr(0, brackets).rfind(' ') + 1;
    const size_t end = brackets - begin;
    if (!strip) {
        return pretty_function.substr(begin, end);
    }

    auto method_name = pretty_function.substr(begin, end);
    size_t count = 0, index = method_name.length();
    while (true) {
        index = method_name.rfind("::", index);
        if (index == std::basic_string<char>::npos) {
            if (count == 1) {
                return method_name.substr(method_name.rfind("::") + 2);
            }
            break;
        }
        count++;
        if (count == 2) {
            return method_name.substr(index + 2);
        }
        index -= 2;
    }

    return method_name;
}

bool Logger::open(const char *_log_file) {
    if (opened) {
        close();
    }

    log_file = _log_file;

    if (log_rotation) {
        log_real_file = gen_real_file(log_file);
    } else {
        log_real_file = log_file;
    }

    auto log_fd = ::open(log_real_file.c_str(), O_APPEND | O_RDWR | O_CREAT, 0666);
    if (log_fd < 0) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_SYSTEM_CALL_FAIL,
                         "open('%s') failed. Error: %s[%d]",
                         log_real_file.c_str(),
                         strerror(errno),
                         errno);
        opened = false;
        log_file = "";
        log_real_file = "";

        return false;
    } else {
        opened = true;
        log_fp = fdopen(log_fd, "a");

        return true;
    }
}

void Logger::set_stream(FILE *stream) {
    if (opened) {
        close();
    }
    log_fp = stream;
}

void Logger::close() {
    if (opened) {
        fclose(log_fp);
        log_fp = stdout;
        log_file = "";
        opened = false;
    }
}

int Logger::get_level() const {
    return log_level;
}

void Logger::set_level(int level) {
    if (level < SW_LOG_DEBUG) {
        level = SW_LOG_DEBUG;
    }
    if (level > SW_LOG_NONE) {
        level = SW_LOG_NONE;
    }
    log_level = level;
}

void Logger::set_rotation(int _rotation) {
    log_rotation = _rotation;
}

bool Logger::redirect_stdout_and_stderr(bool enable) {
    if (enable) {
        if (!opened) {
            swoole_warning("no log file opened");
            return false;
        }
        if (redirected) {
            swoole_warning("has been redirected");
            return false;
        }
        if ((stdout_fd = dup(STDOUT_FILENO)) < 0) {
            swoole_sys_warning("dup(STDOUT_FILENO) failed");
            return false;
        }
        if ((stderr_fd = dup(STDERR_FILENO)) < 0) {
            swoole_sys_warning("dup(STDERR_FILENO) failed");
            return false;
        }
        swoole_redirect_stdout(fileno(log_fp));
        redirected = true;
    } else {
        if (!redirected) {
            swoole_warning("no redirected");
            return false;
        }
        if (dup2(stdout_fd, STDOUT_FILENO) < 0) {
            swoole_sys_warning("dup2(STDOUT_FILENO) failed");
        }
        if (dup2(stderr_fd, STDERR_FILENO) < 0) {
            swoole_sys_warning("dup2(STDERR_FILENO) failed");
        }
        sw_close_file(stdout_fd);
        sw_close_file(stderr_fd);
        stdout_fd = -1;
        stderr_fd = -1;
        redirected = false;
    }

    return true;
}

void Logger::reset() {
    date_format = SW_LOG_DEFAULT_DATE_FORMAT;
    date_with_microseconds = false;
    log_rotation = SW_LOG_ROTATION_SINGLE;
    log_level = SW_LOG_INFO;
}

bool Logger::set_date_format(const char *format) {
    char date_str[SW_LOG_DATE_STRLEN];
    time_t now_sec;

    now_sec = ::time(nullptr);
    std::tm now_tm = swoole::get_local_tm(now_sec);
    size_t l_data_str = std::strftime(date_str, sizeof(date_str), format, &now_tm);

    if (l_data_str == 0) {
        swoole_set_last_error(SW_ERROR_INVALID_PARAMS);
        swoole_error_log(
            SW_LOG_WARNING, SW_ERROR_INVALID_PARAMS, "The date format string[length=%ld] is too long", strlen(format));

        return false;
    } else {
        date_format = format;

        return true;
    }
}

void Logger::set_date_with_microseconds(bool enable) {
    date_with_microseconds = enable;
}

void Logger::reopen_without_lock() {
    if (!opened) {
        return;
    }

    std::string new_log_file(log_file);
    close();
    open(new_log_file.c_str());
    if (redirected) {
        swoole_redirect_stdout(fileno(log_fp));
    }
}

void Logger::reopen() {
    std::unique_lock<std::mutex> _lock(lock);
    reopen_without_lock();
}

const char *Logger::get_real_file() {
    return log_real_file.c_str();
}

const char *Logger::get_file() const {
    return log_file.c_str();
}

std::string Logger::gen_real_file(const std::string &file) const {
    char date_str[16];
    auto now_sec = ::time(nullptr);
    const char *fmt;

    switch (log_rotation) {
    case SW_LOG_ROTATION_MONTHLY:
        fmt = "%Y%m";
        break;
    case SW_LOG_ROTATION_HOURLY:
        fmt = "%Y%m%d%H";
        break;
    case SW_LOG_ROTATION_EVERY_MINUTE:
        fmt = "%Y%m%d%H%M";
        break;
    case SW_LOG_ROTATION_DAILY:
    default:
        fmt = "%Y%m%d";
        break;
    }

    std::tm now_tm = swoole::get_local_tm(now_sec);
    size_t l_data_str = std::strftime(date_str, sizeof(date_str), fmt, &now_tm);
    std::string real_file = file + "." + std::string(date_str, l_data_str);

    return real_file;
}

bool Logger::is_opened() const {
    return opened;
}

static const char *log_level_name(int level) {
    switch (level) {
    case SW_LOG_DEBUG:
        return "DEBUG";
    case SW_LOG_TRACE:
        return "TRACE";
    case SW_LOG_NOTICE:
        return "NOTICE";
    case SW_LOG_WARNING:
        return "WARNING";
    case SW_LOG_ERROR:
        return "ERROR";
    case SW_LOG_INFO:
    default:
        return "INFO";
    }
}

void Logger::rotate_if_needed() {
    if (!log_rotation || gen_real_file(log_file) == log_real_file) {
        return;
    }

    // A busy writer can leave rotation to a later message.
    std::unique_lock<std::mutex> guard(lock, std::try_to_lock);
    if (guard.owns_lock()) {
        reopen_without_lock();
    }
}

void Logger::write_line(const char *line, size_t length) {
    std::lock_guard<std::mutex> guard(lock);
#ifndef _WIN32
    if (opened) {
        flockfile(log_fp);
    }
#endif
    fwrite(line, length, 1, log_fp);
    fflush(log_fp);
#ifndef _WIN32
    if (opened) {
        funlockfile(log_fp);
    }
#endif
}

void Logger::put(int level, const char *content, size_t length) {
    if (level < log_level) {
        return;
    }

    char date_str[SW_LOG_DATE_STRLEN + sizeof("<.000000>") - 1];
    const auto now = std::chrono::system_clock::now();
    const auto now_sec = std::chrono::time_point_cast<std::chrono::seconds>(now);
    const auto now_tm = swoole::get_local_tm(std::chrono::system_clock::to_time_t(now_sec));
    size_t date_length = std::strftime(date_str, SW_LOG_DATE_STRLEN, date_format.c_str(), &now_tm);

    rotate_if_needed();

    if (date_with_microseconds) {
        const auto usec = std::chrono::duration_cast<std::chrono::microseconds>(now - now_sec).count();
        date_length +=
            sw_snprintf(date_str + date_length, sizeof(date_str) - date_length, "<.%06d>", static_cast<int>(usec));
    }

#ifdef _WIN32
    int worker_id = 0;
    pid_t worker_pid = GetCurrentProcessId();
    char worker_symbol = '*';
#else
    int worker_id = swoole_get_worker_id();
    pid_t worker_pid = swoole_get_worker_pid();
    if (worker_pid == 0) {
        worker_pid = getpid();
    }
    char worker_symbol = swoole_get_worker_symbol();
#endif

    char line[SW_LOG_BUFFER_SIZE];
    const size_t n = sw_snprintf(line,
                                 sizeof(line),
                                 "[%.*s %c%d.%d]\t%s\t%.*s\n",
                                 static_cast<int>(date_length),
                                 date_str,
                                 worker_symbol,
                                 worker_pid,
                                 worker_id,
                                 log_level_name(level),
                                 static_cast<int>(length),
                                 content);

    write_line(line, n);
    if (display_backtrace_) {
        swoole_print_backtrace();
    }
}
}  // namespace swoole
