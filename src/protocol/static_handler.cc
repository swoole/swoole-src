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

#include "swoole_static_handler.h"
#include "swoole_util.h"
#ifndef _WIN32
#include <dirent.h>
#endif

#include <string>
#include <algorithm>
#include <memory>
#include <cctype>
#ifndef SW_USE_PCRE2_STATIC_REWRITE
#include <iterator>
#include <stdexcept>
#include <regex>
#endif

namespace swoole {
namespace http_server {

#ifndef SW_USE_PCRE2_STATIC_REWRITE
namespace static_rewrite {
struct Pattern {
    std::regex regex;
    explicit Pattern(const std::string &expression, std::regex::flag_type flags = std::regex::ECMAScript)
        : regex(expression, flags) {}
};

void PatternDeleter::operator()(const Pattern *pattern) const {
    delete pattern;
}

PatternPtr compile(const std::string &expression) {
#if defined(_GLIBCXX_RELEASE) && _GLIBCXX_RELEASE >= 7
    // libstdc++'s breadth-first executor avoids a recursive call per input byte.
    // It rejects backreferences, which still need the ordinary ECMAScript executor.
    try {
        return PatternPtr(new Pattern(expression, std::regex::ECMAScript | std::regex_constants::__polynomial));
    } catch (const std::regex_error &error) {
        if (error.code() != std::regex_constants::error_complexity) {
            return {};
        }
    }
#endif
    try {
        return PatternPtr(new Pattern(expression));
    } catch (const std::regex_error &) {
        return {};
    }
}

// Bound the result while formatting captures, before allocating the entire replacement.
struct RewriteOutput {
    using value_type = char;
    std::string &output;

    void push_back(char ch) {
        if (output.size() == SW_HTTP_HEADER_MAX_SIZE) {
            throw std::length_error("static rewrite exceeds the header limit");
        }
        output.push_back(ch);
    }
};

Result replace(
    const Pattern &pattern, const std::string &url, const std::string &replacement, uint32_t &, std::string &output) {
    // Some standard library matchers recurse on the subject. Skip only this
    // regex rule so subsequent prefix rules still see the complete request target.
    if (url.size() > SW_HTTP_REWRITE_REGEX_URL_MAX) {
        return Result::NO_MATCH;
    }
    try {
        std::sregex_iterator match(url.begin(), url.end(), pattern.regex), end;
        if (match == end) {
            return Result::NO_MATCH;
        }
        RewriteOutput buffer{output};
        auto out = std::back_inserter(buffer);
        auto last = url.begin();
        for (; match != end; ++match) {
            std::copy(last, (*match)[0].first, out);
            match->format(out, replacement);
            last = (*match)[0].second;
        }
        std::copy(last, url.end(), out);
        return Result::MATCH;
    } catch (const std::length_error &) {
        return Result::LIMIT_EXCEEDED;
    } catch (const std::regex_error &) {
        return Result::NO_MATCH;
    }
}
}  // namespace static_rewrite
#endif

struct RewriteRule {
    std::string pattern;
    std::string replacement;
    static_rewrite::PatternPtr regex;
};

#ifdef _WIN32
static bool resolve_static_handle(HANDLE handle, char (&resolved)[PATH_MAX]) {
    char path[PATH_MAX];
    const DWORD length = GetFinalPathNameByHandleA(handle, path, sizeof(path), FILE_NAME_NORMALIZED);
    if (!length || length >= sizeof(path)) {
        return false;
    }
    std::string normalized(path, length);
    if (normalized.compare(0, 8, "\\\\?\\UNC\\") == 0) {
        normalized.replace(0, 8, "//");
    } else if (normalized.compare(0, 4, "\\\\?\\") == 0) {
        normalized.erase(0, 4);
    }
    std::replace(normalized.begin(), normalized.end(), '\\', '/');
    memcpy(resolved, normalized.c_str(), normalized.length() + 1);
    return true;
}
#endif

static bool resolve_static_path(const char *path, char (&resolved)[PATH_MAX]) {
#ifdef _WIN32
    HANDLE handle = CreateFileA(path,
                                FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr,
                                OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS,
                                nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    const bool ok = resolve_static_handle(handle, resolved);
    CloseHandle(handle);
    return ok;
#else
    return realpath(path, resolved) != nullptr;
#endif
}

static bool stat_static_path(const char *path, FileStatus *info, bool follow_link) {
#ifdef _WIN32
    return ::_stat64(path, info) == 0;
#else
    return (follow_link ? ::stat(path, info) : ::lstat(path, info)) == 0;
#endif
}

static std::string html_escape(const std::string &value) {
    std::string escaped;
    escaped.reserve(value.length());

    for (const char c : value) {
        switch (c) {
        case '&':
            escaped.append("&amp;");
            break;
        case '<':
            escaped.append("&lt;");
            break;
        case '>':
            escaped.append("&gt;");
            break;
        case '"':
            escaped.append("&quot;");
            break;
        case '\'':
            escaped.append("&#39;");
            break;
        default:
            escaped.push_back(c);
            break;
        }
    }

    return escaped;
}

static std::string percent_encode_path_segment(const std::string &value) {
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string encoded;
    encoded.reserve(value.length());

    for (const unsigned char c : value) {
        if (isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
            encoded.push_back(c);
        } else {
            encoded.push_back('%');
            encoded.push_back(hex[c >> 4]);
            encoded.push_back(hex[c & 0x0f]);
        }
    }

    return encoded;
}

static bool parse_http_date(const std::string &value, time_t &result) {
    if (value.empty() || value.length() > 63 || value.find('\0') != std::string::npos) {
        return false;
    }
    static const char *formats[] = {
        SW_HTTP_RFC1123_DATE_GMT, SW_HTTP_RFC1123_DATE_UTC, SW_HTTP_RFC850_DATE, SW_HTTP_ASCTIME_DATE};
    for (const auto *format : formats) {
        tm parsed{};
        const char *end = strptime(value.c_str(), format, &parsed);
        if (!end || *end) {
            continue;
        }
        result = make_utc_time(parsed);
        const tm check = get_utc_tm(result);
        // Reject dates normalized by the calendar conversion (for example February 31).
        if (check.tm_year == parsed.tm_year && check.tm_mon == parsed.tm_mon && check.tm_mday == parsed.tm_mday &&
            check.tm_hour == parsed.tm_hour && check.tm_min == parsed.tm_min && check.tm_sec == parsed.tm_sec) {
            return true;
        }
    }
    return false;
}

static bool match_etag(const std::string &value, const std::string &etag, bool weak) {
    size_t pos = 0;
    while (pos < value.length()) {
        while (pos < value.length() && (value[pos] == ' ' || value[pos] == '\t')) {
            ++pos;
        }
        if (pos == value.length()) {
            return false;
        }
        if (value[pos] == '*') {
            ++pos;
            while (pos < value.length() && (value[pos] == ' ' || value[pos] == '\t')) {
                ++pos;
            }
            return pos == value.length();
        }
        const bool weak_tag = value.compare(pos, 2, "W/") == 0;
        if (weak_tag) {
            pos += 2;
        }
        if (pos >= value.length() || value[pos] != '"') {
            return false;
        }
        const size_t start = pos++;
        const size_t end = value.find('"', pos);
        if (end == std::string::npos) {
            return false;
        }
        pos = end + 1;
        const bool matches = (!weak_tag || weak) && value.compare(start, pos - start, etag) == 0;
        while (pos < value.length() && (value[pos] == ' ' || value[pos] == '\t')) {
            ++pos;
        }
        if (pos < value.length() && value[pos] != ',') {
            return false;
        }
        if (matches) {
            return true;
        }
        if (pos < value.length()) {
            ++pos;
        }
    }
    return false;
}

std::string StaticHandler::get_etag() const {
    // Metadata-based validator, like common static servers; no file-content hash
    // or per-request reads are needed. Nanoseconds distinguish subsecond updates.
    long nanoseconds = 0;
#ifdef __MACH__
    nanoseconds = file_stat.st_mtimespec.tv_nsec;
#elif !defined(_WIN32)
    nanoseconds = file_stat.st_mtim.tv_nsec;
#endif
    char value[96];
    const int length = snprintf(value,
                                sizeof(value),
                                "\"%llx-%llx-%lx\"",
                                static_cast<unsigned long long>(get_file_mtime()),
                                static_cast<unsigned long long>(get_filesize()),
                                static_cast<unsigned long>(nanoseconds));
    return {value, static_cast<size_t>(length)};
}

int StaticHandler::evaluate_preconditions(const std::string &if_match,
                                          const std::string &if_unmodified_since,
                                          const std::string &if_none_match,
                                          const std::string &if_modified_since) const {
    // RFC 9110 section 13.2.2: entity tags take precedence over date validators.
    time_t date;
    if (!if_match.empty()) {
        if (!match_etag(if_match, get_etag(), false)) {
            return SW_HTTP_PRECONDITION_FAILED;
        }
    } else if (parse_http_date(if_unmodified_since, date) && get_file_mtime() > date) {
        return SW_HTTP_PRECONDITION_FAILED;
    }
    if (!if_none_match.empty()) {
        if (match_etag(if_none_match, get_etag(), true)) {
            return SW_HTTP_NOT_MODIFIED;
        }
    } else if (is_modified(if_modified_since)) {
        return SW_HTTP_NOT_MODIFIED;
    }
    return SW_HTTP_OK;
}

std::string StaticHandler::get_directory_redirect() const {
    if (!is_dir() || request_url != original_url) {
        return {};
    }
    const auto query = original_url.find_first_of("?#");
    const auto path = original_url.substr(0, query);
    if (path.empty() || path.back() == '/') {
        return {};
    }
    // A relative Location must not become a network-path reference (//host/).
    const auto first = path.find_first_not_of('/');
    std::string location = "/" + path.substr(first == std::string::npos ? path.length() : first) + "/";
    if (query != std::string::npos) {
        location += original_url.substr(query);
    }
    return location;
}

bool StaticHandler::is_modified(const std::string &date_if_modified_since) const {
    time_t date;
    return parse_http_date(date_if_modified_since, date) && date >= get_file_mtime();
}

bool StaticHandler::is_modified_range(const std::string &date_range) const {
    if (!date_range.empty() && date_range.front() == '"') {
        return date_range != get_etag();
    }
    time_t date;
    // If-Range requires a strong entity tag or an exactly matching HTTP-date.
    return !parse_http_date(date_range, date) || date != get_file_mtime();
}

std::string StaticHandler::get_date() {
    char date_[64];
    time_t now = ::time(nullptr);
    tm tm1 = get_utc_tm(now);
    // HTTP dates require a literal GMT suffix, independent of libc's UTC zone name.
    strftime(date_, sizeof(date_), SW_HTTP_RFC1123_DATE_GMT, &tm1);
    return date_;
}

std::string StaticHandler::get_date_last_modified() const {
    char date_last_modified[64];
    time_t file_mtime = get_file_mtime();
    tm tm2 = get_utc_tm(file_mtime);
    strftime(date_last_modified, sizeof(date_last_modified), SW_HTTP_RFC1123_DATE_GMT, &tm2);
    return date_last_modified;
}

bool StaticHandler::get_absolute_path() {
    char abs_path[PATH_MAX];
    if (!resolve_static_path(filename, abs_path)) {
        return false;
    }

    size_t abs_path_len = strlen(abs_path);
    if (abs_path_len >= PATH_MAX) {
        return false;
    }
    memcpy(filename, abs_path, abs_path_len + 1);
    l_filename = abs_path_len;
    return true;
}

bool StaticHandler::matches_location(const char *path, size_t length, bool directory) const {
    for (const auto &location : config.locations) {
        size_t prefix_length = location.size();
        // realpath() drops the trailing slash when resolving the location directory itself.
        if (directory && prefix_length == length + 1 && location.back() == '/') {
            --prefix_length;
        }
        // The location must end at a path boundary: "/static" does not cover "/static-secret.php".
        if (swoole_str_istarts_with(path, length, location.c_str(), prefix_length) &&
            (length <= prefix_length || path[prefix_length] == '/' || location.back() == '/')) {
            return true;
        }
    }
    return false;
}

bool StaticHandler::try_serve() {
    config.apply_rewrite_rules(this);
    if (status_code == SW_HTTP_SERVICE_UNAVAILABLE) {
        return true;
    }

    char *p = filename;
    const char *url = request_url.c_str();
    size_t url_length = request_url.length();
    /**
     * discard the url parameter
     * [/test.jpg?version=1#position] -> [/test.jpg]
     */
    auto params = (char *) memchr(url, '?', url_length);
    if (params == nullptr) {
        params = (char *) memchr(url, '#', url_length);
    }
    size_t n = params ? params - url : url_length;
    // The path is appended to document_root verbatim: without a leading '/' it would name a sibling of the
    // document root ("/var/www" + "2/x" == "/var/www2/x"). Only origin-form targets are served as files.
    if (n == 0 || url[0] != '/') {
        return false;
    }

    const std::string &document_root = config.get_document_root();
    const size_t l_document_root = document_root.length();

    if (!config.locations.empty()) {
        location_matched = matches_location(url, n);
        if (!location_matched) {
            return false;
        }
    }
    if (l_document_root >= PATH_MAX || n >= PATH_MAX - l_document_root) {
        return catch_error();
    }
    memcpy(p, document_root.c_str(), l_document_root);
    p += l_document_root;
    const auto hex = [](unsigned char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    };
    // URI paths are not form data: '+' is literal, and only the URL is decoded.
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = url[i];
        if (c == '%') {
            if (i + 2 >= n || hex(url[i + 1]) < 0 || hex(url[i + 2]) < 0) {
                status_code = SW_HTTP_BAD_REQUEST;
                return true;
            }
            c = (hex(url[i + 1]) << 4) | hex(url[i + 2]);
            i += 2;
        }
        if (c == 0
#ifdef _WIN32
            || c == '\\' || c == ':'
#endif
        ) {
            status_code = SW_HTTP_BAD_REQUEST;
            return true;
        }
        *p++ = c;
    }
    *p = '\0';
    dir_path.assign(url, n);
    l_filename = p - filename;

    // The file does not exist
    if (!stat_static_path(filename, &file_stat, false)) {
        return catch_error();
    }

#ifdef _WIN32
    // Windows resolves reparse points and normalizes separators through the file handle.
    if (config.document_root.empty() || !get_absolute_path() || !is_located_in_document_root() ||
        !stat_static_path(filename, &file_stat, false)) {
        return catch_error();
    }
    const size_t path_offset = l_document_root - (document_root.back() == '/');
    if (location_matched && !matches_location(filename + path_offset, l_filename - path_offset, is_dir())) {
        return false;
    }
#else
    // The filename is relative path, allows for the resolution of symbolic links.
    // This path is formed by concatenating the document root and that is permitted for access.
    if (is_absolute_path()) {
        if (is_link()) {
            // Use the realpath function to resolve a symbolic link to its actual path.
            if (!get_absolute_path()) {
                return catch_error();
            }
            if (!stat_static_path(filename, &file_stat, false)) {
                return catch_error();
            }
        }
    } else {
        if (!get_absolute_path() || !is_located_in_document_root()) {
            return catch_error();
        }
        // Recheck all configured prefixes after resolving "..". Overlapping locations have no defined order.
        if (location_matched && !matches_location(filename + l_document_root, l_filename - l_document_root, is_dir())) {
            return false;
        }
    }

#endif

    if (!config.index_files.empty() && is_dir()) {
        return true;
    }

    if (config.autoindex && is_dir()) {
        return true;
    }

    if (!location_matched && !mime_type::exists(filename)) {
        return false;
    }

    if (!is_file()) {
        return false;
    }

    return true;
}

bool StaticHandler::try_serve_index_file() {
    if (!config.index_files.empty() && is_dir()) {
        // Index lookup is proportional to the configured candidates, not directory size.
        for (const auto &candidate : config.index_files) {
            if (set_filename(candidate)) {
                index_file = candidate;
                return true;
            }
        }
        return is_enabled_auto_index();
    }
    return true;
}

bool StaticHandler::open_file() {
    if (is_dir()) {
        return true;
    }
    auto opened = std::make_shared<File>(filename, File::READ | File::BINARY | File::NONBLOCK);
    FileStatus opened_stat;
    if (!opened->ready() || !opened->stat(&opened_stat) || !S_ISREG(opened_stat.st_mode)) {
        return false;
    }
#ifdef _WIN32
    char resolved[PATH_MAX];
    if (!resolve_static_handle(reinterpret_cast<HANDLE>(_get_osfhandle(opened->get_fd())), resolved)) {
        return false;
    }
    l_filename = strlen(resolved);
    memcpy(filename, resolved, l_filename + 1);
    if (!is_located_in_document_root()) {
        return false;
    }
#endif
    // Validators and send tasks use this descriptor's metadata, not a later path lookup.
    file_stat = opened_stat;
    file = std::move(opened);
    return true;
}

size_t StaticHandler::make_index_page(String *buffer) {
    get_dir_files();

    if (dir_path.empty() || dir_path.back() != '/') {
        dir_path.append("/");
    }
    const std::string escaped_dir_path = html_escape(dir_path);

    buffer->format_impl(String::FORMAT_APPEND | String::FORMAT_GROW,
                        "<html>\n"
                        "<head>\n"
                        "\t<meta charset='UTF-8'>\n<title>Index of %s</title>"
                        "</head>\n"
                        "<body>\n" SW_HTTP_PAGE_CSS "<h1>Index of %s</h1>"
                        "\t<ul>\n",
                        escaped_dir_path.c_str(),
                        escaped_dir_path.c_str());

    for (const auto &dir_file : dir_files) {
        if (dir_file == "." || (dir_path == "/" && dir_file == "..")) {
            continue;
        }
        std::string escaped_href = escaped_dir_path + percent_encode_path_segment(dir_file);
        std::string escaped_name = html_escape(dir_file);

        buffer->format_impl(String::FORMAT_APPEND | String::FORMAT_GROW,
                            "\t\t<li><a href=\"%s\">%s</a></li>\n",
                            escaped_href.c_str(),
                            escaped_name.c_str());
    }

    buffer->append(SW_STRL("\t</ul>\n" SW_HTTP_POWER_BY "</body>\n</html>\n"));

    return buffer->length;
}

bool StaticHandler::get_dir_files() {
    if (!dir_files.empty()) {
        return true;
    }

    if (!is_dir()) {
        return false;
    }

    const auto close_dir = [](DIR *dir) { sw_closedir(dir); };
    std::unique_ptr<DIR, decltype(close_dir)> dir(sw_opendir(filename), close_dir);
    if (!dir) {
        return false;
    }

    while (auto *entry = sw_readdir(dir.get())) {
        dir_files.emplace(entry->d_name);
    }

    return true;
}

bool StaticHandler::set_filename(const std::string &name) {
    const size_t separator = l_filename && filename[l_filename - 1] == '/' ? 0 : 1;
    if (l_filename + separator + name.length() >= PATH_MAX) {
        return false;
    }
    std::string candidate(filename, l_filename);
    if (separator) {
        candidate += '/';
    }
    candidate += name;
    FileStatus candidate_stat;
    if (!stat_static_path(candidate.c_str(), &candidate_stat, true) || !S_ISREG(candidate_stat.st_mode)) {
        return false;
    }
    // Failed candidates leave the directory intact for the next candidate/autoindex.
    memcpy(filename, candidate.c_str(), candidate.length() + 1);
    l_filename = candidate.length();
    file_stat = candidate_stat;
    return true;
}

void StaticHandler::parse_range(const char *range, const char *if_range) {
    // Publish a plan only after the complete header has been validated. A malformed
    // later range must never leave executable tasks or multipart lengths behind.
    tasks.clear();
    end_part.clear();
    content_length = 0;
    status_code = SW_HTTP_OK;
    const size_t file_size = get_filesize();
    const auto full_response = [&]() {
        task_t task{};
        task.length = content_length = file_size;
        tasks.clear();
        tasks.push_back(task);
        status_code = SW_HTTP_OK;
    };
    if (!range || !*range || !SW_STR_ISTARTS_WITH(range, strlen(range), "bytes=") || file_size == 0) {
        full_response();
        return;
    }

    if (if_range && *if_range && is_modified_range(if_range)) {
        full_response();
        return;
    }

    static constexpr size_t max_ranges = 16;
    size_t range_count = 0;
    size_t selected_bytes = 0;
    bool excessive = false;
    std::vector<task_t> ranges;
    const char *p = range + 6;
    const auto skip_space = [&]() {
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
    };
    const auto number = [&](size_t &value) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        value = 0;
        do {
            const size_t digit = *p++ - '0';
            if (value > (SIZE_MAX - digit) / 10) {
                return false;
            }
            value = value * 10 + digit;
        } while (*p >= '0' && *p <= '9');
        return true;
    };
    for (;;) {
        skip_space();
        size_t start = 0, end = 0;
        if (*p == '-') {
            ++p;
            if (!number(end)) {
                status_code = SW_HTTP_RANGE_NOT_SATISFIABLE;
                return;
            }
            start = end < file_size ? file_size - end : 0;
            end = file_size;
        } else {
            if (!number(start)) {
                status_code = SW_HTTP_RANGE_NOT_SATISFIABLE;
                return;
            }
            skip_space();
            if (*p != '-') {
                status_code = SW_HTTP_RANGE_NOT_SATISFIABLE;
                return;
            }
            ++p;
            skip_space();
            if (*p == ',' || *p == '\0') {
                end = file_size;
            } else if (!number(end) || start > end) {
                status_code = SW_HTTP_RANGE_NOT_SATISFIABLE;
                return;
            } else {
                end = end >= file_size ? file_size : end + 1;
            }
        }
        skip_space();
        if (*p != ',' && *p != '\0') {
            status_code = SW_HTTP_RANGE_NOT_SATISFIABLE;
            return;
        }
        if (++range_count > max_ranges) {
            excessive = true;
        }
        if (start < end) {
            if (end - start > file_size - selected_bytes) {
                excessive = true;
            } else {
                selected_bytes += end - start;
            }
            task_t task{};
            task.offset = start;
            task.length = end - start;
            if (!excessive) {
                ranges.push_back(task);
            }
        }
        if (!*p) {
            break;
        }
        ++p;
    }
    if (excessive) {
        full_response();
        return;
    }
    if (ranges.empty()) {
        status_code = SW_HTTP_RANGE_NOT_SATISFIABLE;
        return;
    }

    size_t length = 0;
    if (ranges.size() == 1) {
        length = ranges.front().length;
    } else {
        for (auto &task : ranges) {
            const int n = snprintf(task.part_header,
                                   sizeof(task.part_header),
                                   "%s--%s\r\nContent-Type: %s\r\n"
                                   "Content-Range: bytes %zu-%zu/%zu\r\n\r\n",
                                   &task == &ranges.front() ? "" : "\r\n",
                                   get_boundary().c_str(),
                                   get_mimetype().c_str(),
                                   static_cast<size_t>(task.offset),
                                   static_cast<size_t>(task.offset) + task.length - 1,
                                   file_size);
            if (n < 0 || static_cast<size_t>(n) >= sizeof(task.part_header) ||
                task.length > SIZE_MAX - static_cast<size_t>(n) ||
                length > SIZE_MAX - task.length - static_cast<size_t>(n)) {
                status_code = SW_HTTP_RANGE_NOT_SATISFIABLE;
                return;
            }
            length += task.length + n;
        }
        const std::string terminator = "\r\n--" + get_boundary() + "--\r\n";
        if (length > SIZE_MAX - terminator.length()) {
            status_code = SW_HTTP_RANGE_NOT_SATISFIABLE;
            return;
        }
        end_part = terminator;
        length += end_part.length();
    }
    tasks = std::move(ranges);
    content_length = length;
    status_code = SW_HTTP_PARTIAL_CONTENT;
}

bool StaticHandlerConfig::set_document_root(const std::string &path) {
    if (path.length() >= PATH_MAX) {
        swoole_error_log(
            SW_LOG_WARNING, SW_ERROR_NAME_TOO_LONG, "The length of document_root must be less than %d", PATH_MAX);
        return false;
    }

    char resolved[PATH_MAX];
    if (path.find('\0') != std::string::npos || !resolve_static_path(path.c_str(), resolved)) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_DIR_NOT_EXIST, "document_root[%s] does not exist", path.c_str());
        return false;
    }
    document_root = resolved;
    return true;
}

void StaticHandlerConfig::add_location(const std::string &location) {
    locations.emplace(location);
}

void StaticHandlerConfig::add_index_file(const std::string &file) {
    if (std::find(index_files.begin(), index_files.end(), file) == index_files.end()) {
        index_files.emplace_back(file);
    }
}

bool StaticHandler::is_located_in_document_root() const {
    const auto &root = config.document_root;
    const size_t length = root.length();
#ifdef _WIN32
    return !root.empty() && l_filename >= length &&
           (l_filename == length || root.back() == '/' || filename[length] == '/') &&
           swoole_str_istarts_with(filename, l_filename, root.c_str(), length);
#else
    return l_filename > length && filename[length] == '/' &&
           swoole_str_starts_with(filename, l_filename, root.c_str(), length);
#endif
}

void StaticHandlerConfig::add_rewrite_rule(const std::string &pattern, const std::string &replacement) {
    RewriteRule rule;
    rule.replacement = replacement;

    if (pattern.length() >= 2 && pattern.at(0) == '~' && pattern.at(pattern.length() - 1) == '~') {
        rule.regex = static_rewrite::compile(pattern.substr(1, pattern.length() - 2));
        if (!rule.regex) {
            return;
        }
    } else {
        rule.pattern = pattern;
    }

    if (rewrite_rules == nullptr) {
        rewrite_rules = std::make_shared<std::vector<RewriteRule>>();
    }
    rewrite_rules->emplace_back(std::move(rule));
}

bool StaticHandlerConfig::apply_rewrite_rules(StaticHandler *handler) const {
    if (!rewrite_rules || rewrite_rules->empty()) {
        return false;
    }

    const auto &current_url = handler->get_request_url();
    uint32_t work = 0;
    for (const auto &rule : *rewrite_rules) {
        if (rule.regex) {
            std::string rewritten_url;
            const auto result =
                static_rewrite::replace(*rule.regex, current_url, rule.replacement, work, rewritten_url);
            if (result == static_rewrite::Result::LIMIT_EXCEEDED) {
                handler->status_code = SW_HTTP_SERVICE_UNAVAILABLE;
                return false;
            }
            if (result == static_rewrite::Result::MATCH && rewritten_url != current_url) {
                handler->set_request_url(rewritten_url);
                return true;
            }
        } else if (starts_with(current_url, rule.pattern)) {
            handler->set_request_url(rule.replacement + current_url.substr(rule.pattern.length()));
            return true;
        }
    }

    return false;
}
bool StaticHandler::select() {
    if (!try_serve()) {
        return false;
    }
    if (status_code != SW_HTTP_OK) {
        return true;
    }
    // Index lookup can replace the directory with a file, so compute the redirect first.
    redirect = get_directory_redirect();
    return try_serve_index_file() && open_file();
}

void StaticHandler::prepare_http1_response(const char *request, size_t header_length) {
    if (status_code != SW_HTTP_OK || !redirect.empty()) {
        prepare_response({});
        return;
    }

    using detail::HeaderField;
    HeaderField if_match("If-Match"), if_unmodified_since("If-Unmodified-Since");
    HeaderField if_none_match("If-None-Match"), if_modified_since("If-Modified-Since");
    HeaderField range("Range"), if_range("If-Range");
    detail::find_headers(request,
                         header_length,
                         {&if_match, &if_unmodified_since, &if_none_match, &if_modified_since, &range, &if_range});
    prepare_response({if_match.str(),
                      if_unmodified_since.str(),
                      if_none_match.str(),
                      if_modified_since.str(),
                      range.str(),
                      if_range.str()});
}

void StaticHandler::prepare_response(const StaticRequestHeaders &headers) {
    if (status_code == SW_HTTP_NOT_FOUND) {
        content_length = sizeof(SW_HTTP_PAGE_404) - 1;
        return;
    }
    if (status_code != SW_HTTP_OK) {
        return;
    }
    if (!redirect.empty()) {
        status_code = SW_HTTP_MOVED_PERMANENTLY;
        return;
    }
    status_code = evaluate_preconditions(
        headers.if_match, headers.if_unmodified_since, headers.if_none_match, headers.if_modified_since);
    if (status_code != SW_HTTP_OK) {
        return;
    }
    if (!has_index_file() && is_enabled_auto_index() && is_dir()) {
        index_page = std::make_unique<String>(1024);
        content_length = make_index_page(index_page.get());
        return;
    }

    parse_range(headers.range.c_str(), headers.if_range.c_str());
    if (status_code == SW_HTTP_RANGE_NOT_SATISFIABLE) {
        content_range = "bytes */" + std::to_string(get_filesize());
    } else if (status_code == SW_HTTP_PARTIAL_CONTENT && tasks.size() == 1) {
        const auto &part = tasks.front();
        content_range = "bytes " + std::to_string(part.offset) + "-" + std::to_string(part.offset + part.length - 1) +
                        "/" + std::to_string(get_filesize());
    }
}

const char *StaticHandler::get_body() const {
    if (status_code == SW_HTTP_NOT_FOUND) {
        return SW_HTTP_PAGE_404;
    }
    return index_page ? index_page->str : nullptr;
}

bool StaticHandler::send_http1(bool head, bool keep_alive, StaticResponseWriter &writer) {
    String header(1024);
    header.append_format("HTTP/1.1 %s\r\nConnection: %s\r\nDate: %s\r\nServer: %s\r\n",
                         get_status_message(status_code),
                         keep_alive ? "keep-alive" : "close",
                         get_date().c_str(),
                         SW_HTTP_SERVER_SOFTWARE);
    if (status_code != SW_HTTP_NOT_MODIFIED) {
        header.append_format("Content-Length: %zu\r\nContent-Type: %s\r\n", content_length, get_content_type().c_str());
    }
    if (status_code != SW_HTTP_NOT_FOUND && status_code != SW_HTTP_BAD_REQUEST &&
        status_code != SW_HTTP_SERVICE_UNAVAILABLE) {
        header.append_format("Last-Modified: %s\r\n", get_date_last_modified().c_str());
    }
    if (status_code == SW_HTTP_OK || status_code == SW_HTTP_PARTIAL_CONTENT || status_code == SW_HTTP_NOT_MODIFIED ||
        status_code == SW_HTTP_PRECONDITION_FAILED || status_code == SW_HTTP_RANGE_NOT_SATISFIABLE) {
        header.append_format("ETag: %s\r\n", get_etag().c_str());
    }
    if (!redirect.empty()) {
        header.append_format("Location: %s\r\n", redirect.c_str());
    }
    if (!content_range.empty()) {
        header.append_format("Content-Range: %s\r\n", content_range.c_str());
    } else if (accepts_ranges()) {
        header.append(SW_STRL("Accept-Ranges: bytes\r\n"));
    }
    header.append(SW_STRL(SW_CRLF));
    if (!writer.write(header.str, header.length)) {
        return false;
    }
    if (head || content_length == 0) {
        return true;
    }
    if (const auto *body = get_body()) {
        return writer.write(body, content_length);
    }
    const bool multipart = tasks.size() > 1;
    for (const auto &part : tasks) {
        if (multipart && !writer.write(part.part_header, strlen(part.part_header))) {
            return false;
        }
        if (part.length && !writer.send_file(file, part.offset, part.length)) {
            return false;
        }
    }
    return !multipart || writer.write(end_part.data(), end_part.size());
}

}  // namespace http_server
}  // namespace swoole
