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

#include "swoole_file.h"

#include <utility>

int swoole_tmpfile(char *filename) {
#if defined(_WIN32)
    if (_mktemp_s(filename, strlen(filename) + 1) != 0) {
        swoole_sys_warning("_mktemp_s('%s') failed", filename);
        return SW_ERR;
    }

    // Use sw_open to create the temporary file with exclusive access
    int tmp_fd = sw_open(filename, O_RDWR | O_CREAT | O_EXCL, 0644);
    if (tmp_fd < 0) {
        swoole_sys_warning("sw_open('%s') failed", filename);
        return SW_ERR;
    }
#elif defined(HAVE_MKOSTEMP) && defined(HAVE_EPOLL)
    // mkostemp already creates the file and opens it RDWR.
    // Only pass cloexec-compatible flags: Android Bionic rejects
    // O_WRONLY|O_CREAT with EINVAL (breaks HTTP multipart uploads).
    int tmp_fd = mkostemp(filename, O_CLOEXEC);
#else
    int tmp_fd = mkstemp(filename);
#endif

    if (tmp_fd < 0) {
        swoole_sys_warning("mkstemp('%s') failed", filename);
        return SW_ERR;
    } else {
        return tmp_fd;
    }
}

namespace swoole {

ssize_t file_get_size(FILE *fp) {
    fflush(fp);
    return file_get_size(fileno(fp));
}

ssize_t file_get_size(const std::string &filename) {
    File file(filename, File::READ);
    if (sw_unlikely(!file.ready())) {
        swoole_set_last_error(errno);
        return -1;
    }
    return file.get_size();
}

ssize_t file_get_size(int fd) {
    FileStatus file_stat;
    if (sw_fstat(fd, &file_stat) < 0) {
        swoole_set_last_error(errno);
        return -1;
    }
    if (!S_ISREG(file_stat.st_mode)) {
        swoole_set_last_error(EISDIR);
        return -1;
    }
    return file_stat.st_size;
}

std::shared_ptr<String> file_get_contents(const std::string &filename) {
    File fp(filename, O_RDONLY);
    if (sw_unlikely(!fp.ready())) {
        swoole_sys_warning("open('%s') failed", filename.c_str());
        return nullptr;
    }

    ssize_t filesize = fp.get_size();
    if (sw_unlikely(filesize < 0)) {
        return nullptr;
    } else if (filesize == 0) {
        swoole_error_log(SW_LOG_TRACE, SW_ERROR_FILE_EMPTY, "file[%s] is empty", filename.c_str());
        return nullptr;
    } else if (filesize > SwooleG.max_file_content) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_FILE_TOO_LARGE, "file[%s] is too large", filename.c_str());
        return nullptr;
    }

    std::shared_ptr<String> content = std::make_shared<String>(filesize + 1);
    ssize_t read_bytes = fp.read_all(content->str, filesize);
    content->length = read_bytes;
    content->str[read_bytes] = '\0';
    return content;
}

File make_tmpfile() {
    char *tmpfile = sw_tg_buffer()->str;
    size_t l = swoole_strlcpy(tmpfile, swoole_get_task_tmpdir().c_str(), SW_TASK_TMP_PATH_SIZE);
    int tmp_fd = swoole_tmpfile(tmpfile);
    if (sw_unlikely(tmp_fd < 0)) {
        return File(-1);
    } else {
        return {tmp_fd, std::string(tmpfile, l)};
    }
}

bool file_put_contents(const std::string &filename, const char *content, size_t length) {
    if (length == 0) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_FILE_EMPTY, "content is empty");
        return false;
    }
    if (length > SwooleG.max_file_content) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_FILE_TOO_LARGE, "content is too large");
        return false;
    }
    File file(filename, O_WRONLY | O_TRUNC | O_CREAT, 0666);
    if (sw_unlikely(!file.ready())) {
        swoole_sys_warning("open('%s') failed", filename.c_str());
        return false;
    }
    return file.write_all(content, length);
}

bool file_exists(const std::string &filename) {
    return sw_access(filename.c_str(), F_OK) == 0;
}

File::File(const std::string &path, int oflags) : File(-1) {
    open(path, oflags);
}

File::File(const std::string &path, int oflags, int mode) : File(-1) {
    open(path, oflags, mode);
}

File::File(File &&other) noexcept
    : fd_(std::exchange(other.fd_, -1)), flags_(std::exchange(other.flags_, 0)), path_(std::move(other.path_)) {}

File &File::operator=(File &&other) noexcept {
    if (this != &other) {
        close();
        fd_ = std::exchange(other.fd_, -1);
        flags_ = std::exchange(other.flags_, 0);
        path_ = std::move(other.path_);
    }
    return *this;
}

bool File::open(const std::string &path, int oflags, int mode) {
    std::string new_path(path);
    close();

#ifdef _WIN32
    fd_ = sw_open(new_path.c_str(), oflags, mode);
#else
    if (oflags & CREATE) {
        fd_ = ::open(new_path.c_str(), oflags, mode == 0 ? 0644 : mode);
    } else {
        fd_ = ::open(new_path.c_str(), oflags);
    }
#endif

    path_ = std::move(new_path);
    flags_ = oflags;
    return ready();
}

bool File::close() {
    if (fd_ == -1) {
        return false;
    }
    int tmp_fd = fd_;
    fd_ = -1;
    return sw_close_file(tmp_fd) == 0;
}

bool File::stat(FileStatus *_stat) const {
    if (::sw_fstat(fd_, _stat) < 0) {
        swoole_sys_warning("fstat() failed");
        return false;
    }
    return true;
}

File::~File() {
    if (fd_ >= 0) {
        sw_close_file(fd_);
    }
}

static swReturnCode catch_fs_error(const ssize_t rv, const int error) {
    if (rv == 0) {
        return SW_CLOSE;
    }
    if (error == EINTR || error == EAGAIN || error == EWOULDBLOCK) {
        return SW_CONTINUE;
    }
    return SW_ERROR;
}

size_t File::write_all(const void *data, size_t len) const {
    size_t written_bytes = 0;
    while (written_bytes < len) {
        ssize_t n;
        if (flags_ & APPEND) {
            n = write((char *) data + written_bytes, len - written_bytes);
        } else {
            n = pwrite((char *) data + written_bytes, len - written_bytes, written_bytes);
        }
        if (n > 0) {
            written_bytes += n;
        } else {
            const auto rc = catch_fs_error(n, errno);
            if (rc == SW_ERROR) {
                swoole_sys_warning("pwrite(%d, %p, %lu, %lu) failed", fd_, data, len - written_bytes, written_bytes);
            } else if (rc == SW_CONTINUE) {
                continue;
            }
            break;
        }
    }
    return written_bytes;
}

size_t File::read_all(void *buf, size_t len) const {
    size_t read_bytes = 0;
    while (read_bytes < len) {
        ssize_t n = pread((char *) buf + read_bytes, len - read_bytes, read_bytes);
        if (n > 0) {
            read_bytes += n;
        } else {
            const auto rc = catch_fs_error(n, errno);
            if (rc == SW_ERROR) {
                swoole_sys_warning("pread(%d, %p, %lu, %lu) failed", fd_, buf, len - read_bytes, read_bytes);
            } else if (rc == SW_CONTINUE) {
                continue;
            }
            break;
        }
    }
    return read_bytes;
}

ssize_t File::read_line(void *_buf, size_t _n) const {
    if (sw_unlikely(_n <= 1)) {
        return 0;
    }
    char *buf = (char *) _buf;
    auto offset = get_offset();
    ssize_t read_bytes = read(buf, _n - 1);
    if (read_bytes <= 0) {
        return read_bytes;
    }
    for (ssize_t i = 0; i < read_bytes; ++i) {
        if (buf[i] == '\0' || buf[i] == '\n') {
            buf[i + 1] = '\0';
            set_offset(offset + i + 1);
            return i + 1;
        }
    }
    buf[read_bytes] = '\0';
    set_offset(offset + read_bytes);
    return read_bytes;
}

std::shared_ptr<String> File::read_content() const {
    ssize_t n = 0;
    auto data = std::make_shared<String>(SW_BUFFER_SIZE_STD);
    while (true) {
        n = read(data->str + data->length, data->size - data->length);
        if (n <= 0) {
            break;
        }
        data->grow((size_t) n);
    }
    return data;
}

}  // namespace swoole
