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

#pragma once

#include "swoole_file.h"
#include "swoole_http.h"
#include "swoole_mime_type.h"

#include <string>
#include <set>
#include <memory>
#include <unordered_set>

namespace swoole {
class File;
namespace http_server {

namespace static_rewrite {
struct Pattern;
struct PatternDeleter {
    void operator()(const Pattern *pattern) const;
};
using PatternPtr = std::unique_ptr<const Pattern, PatternDeleter>;

enum class Result { NO_MATCH, MATCH, LIMIT_EXCEEDED };

PatternPtr compile(const std::string &expression);
Result replace(const Pattern &pattern,
               const std::string &url,
               const std::string &replacement,
               uint32_t &work,
               std::string &output);
}  // namespace static_rewrite

class StaticHandler;
struct RewriteRule;

class StaticHandlerConfig {
    friend class StaticHandler;
    std::string document_root;
    std::unordered_set<std::string> locations;
    std::vector<std::string> index_files;
    std::shared_ptr<std::vector<RewriteRule>> rewrite_rules;

  public:
    bool enabled = false;
    bool autoindex = false;

    bool set_document_root(const std::string &path);
    const std::string &get_document_root() const {
        return document_root;
    }
    void add_location(const std::string &location);
    void add_index_file(const std::string &file);
    void add_rewrite_rule(const std::string &pattern, const std::string &replacement);
    bool apply_rewrite_rules(StaticHandler *handler) const;
};

struct StaticRequestHeaders {
    std::string if_match;
    std::string if_unmodified_since;
    std::string if_none_match;
    std::string if_modified_since;
    std::string range;
    std::string if_range;
};

// HTTP/1 transports own the connection and send offsets from the selected descriptor.
class StaticResponseWriter {
  public:
    virtual ~StaticResponseWriter() = default;
    virtual bool write(const char *data, size_t length) = 0;
    virtual bool send_file(const std::shared_ptr<File> &file, int64_t offset, size_t length) = 0;
};

class StaticHandler {
  private:
    const StaticHandlerConfig &config;
    std::string request_url;
    std::string original_url;
    std::string dir_path;
    std::set<std::string> dir_files;
    std::string index_file;
    typedef struct {
        int64_t offset;
        size_t length;
        char part_header[SW_HTTP_SERVER_PART_HEADER];
    } task_t;
    std::vector<task_t> tasks;

    size_t l_filename = 0;
    char filename[PATH_MAX];
    FileStatus file_stat{};
    std::shared_ptr<File> file;
    bool location_matched = false;
    std::string content_type;
    std::string boundary;
    std::string end_part;
    std::string redirect;
    std::string content_range;
    std::unique_ptr<String> index_page;
    size_t content_length = 0;

    bool matches_location(const char *path, size_t length, bool directory = false) const;

  public:
    int status_code = SW_HTTP_OK;
    StaticHandler(const StaticHandlerConfig &config, const char *url, size_t url_length)
        : config(config), request_url(url, url_length), original_url(url, url_length) {}

    // Select and open the file before building headers or letting the transport write.
    bool select();
    void prepare_http1_response(const char *request, size_t header_length);
    void prepare_response(const StaticRequestHeaders &headers);
    bool send_http1(bool head, bool keep_alive, StaticResponseWriter &writer);
    const std::string &get_redirect() const {
        return redirect;
    }
    const std::string &get_content_range() const {
        return content_range;
    }
    const char *get_body() const;
    bool has_file_body() const {
        return !tasks.empty();
    }
    bool accepts_ranges() const {
        return status_code == SW_HTTP_OK && has_file_body();
    }

    /**
     * @return true: continue to execute backwards
     * @return false: break static handler
     */
    bool try_serve();
    bool try_serve_index_file();
    bool open_file();
    std::string get_directory_redirect() const;
    std::string get_etag() const;
    int evaluate_preconditions(const std::string &if_match,
                               const std::string &if_unmodified_since,
                               const std::string &if_none_match,
                               const std::string &if_modified_since) const;

    const std::shared_ptr<File> &get_file() const {
        return file;
    }

    bool is_modified(const std::string &date_if_modified_since) const;
    bool is_modified_range(const std::string &date_range) const;
    size_t make_index_page(String *buffer);
    bool get_dir_files();
    bool set_filename(const std::string &filename);

    bool catch_error() {
        if (location_matched) {
            status_code = SW_HTTP_NOT_FOUND;
            return true;
        } else {
            return false;
        }
    }

    bool has_index_file() const {
        return !index_file.empty();
    }

    bool is_enabled_auto_index() const {
        return config.autoindex;
    }

    static std::string get_date();

    time_t get_file_mtime() const {
#ifdef __MACH__
        return file_stat.st_mtimespec.tv_sec;
#elif defined(_WIN32)
        return file_stat.st_mtime;
#else
        return file_stat.st_mtim.tv_sec;
#endif
    }

    std::string get_date_last_modified() const;

    const char *get_filename() const {
        return filename;
    }

    const std::string &get_request_url() const {
        return request_url;
    }

    void set_request_url(const std::string &rewritten_url) {
        request_url = rewritten_url;
    }

    const std::string &get_boundary() {
        if (boundary.empty()) {
            boundary = std::string(SW_HTTP_SERVER_BOUNDARY_PREKEY);
            swoole_random_string(boundary, SW_HTTP_SERVER_BOUNDARY_TOTAL_SIZE - sizeof(SW_HTTP_SERVER_BOUNDARY_PREKEY));
        }
        return boundary;
    }

    const std::string &get_content_type() {
        if (tasks.size() > 1) {
            content_type = std::string("multipart/byteranges; boundary=") + get_boundary();
            return content_type;
        } else if (has_file_body() || status_code == SW_HTTP_RANGE_NOT_SATISFIABLE) {
            return get_mimetype();
        }
        content_type = "text/html";
        return content_type;
    }

    const std::string &get_mimetype() const {
        return mime_type::get(get_filename());
    }

    std::string get_filename_std_string() {
        return {filename, l_filename};
    }

    bool get_absolute_path();

    const std::string &get_original_url() const {
        return original_url;
    }

    size_t get_filesize() const {
        return file_stat.st_size;
    }

    const std::vector<task_t> &get_tasks() {
        return tasks;
    }

    bool is_dir() const {
        return S_ISDIR(file_stat.st_mode);
    }

    bool is_link() const {
        return S_ISLNK(file_stat.st_mode);
    }

    bool is_file() const {
        return S_ISREG(file_stat.st_mode);
    }

    bool is_absolute_path() {
        return swoole_strnpos(filename, l_filename, SW_STRL("..")) == -1;
    }

    bool is_located_in_document_root() const;

    size_t get_content_length() const {
        return content_length;
    }

    const std::string &get_end_part() {
        return end_part;
    }

    void parse_range(const char *range, const char *if_range);
};

};  // namespace http_server
};  // namespace swoole
