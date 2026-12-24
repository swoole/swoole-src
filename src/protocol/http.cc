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

#include "swoole_http.h"
#include "swoole_simd.h"
#include "swoole_proxy.h"
#include "swoole_base64.h"

#include "swoole_util.h"
#include "swoole_http2.h"
#include "swoole_websocket.h"
#include "swoole_static_handler.h"
#include "swoole_server.h"

#include "thirdparty/multipart_parser.h"

#include <limits>

using swoole::http_server::Request;
using swoole::http_server::StaticHandler;
using swoole::network::SendfileTask;
using swoole::network::Socket;

struct HttpMethod {
    const char *name;
    size_t length;

    template <size_t N>
    constexpr HttpMethod(const char (&value)[N]) : name(value), length(N - 1) {}
};

// clang-format off
static constexpr HttpMethod http_methods[] = {
    "DELETE", "GET", "HEAD", "POST", "PUT", "PATCH", "CONNECT", "OPTIONS", "TRACE", "COPY", "LOCK", "MKCOL", "MOVE",
    "PROPFIND", "PROPPATCH", "UNLOCK", "REPORT", "MKACTIVITY", "CHECKOUT", "MERGE", "M-SEARCH", "NOTIFY",
    "SUBSCRIBE", "UNSUBSCRIBE", "PURGE", "QUERY", "PRI",
};
// clang-format on

namespace swoole {
HttpProxy *HttpProxy::create(const std::string &host, int port, const std::string &user, const std::string &pwd) {
    auto http_proxy = std::make_unique<HttpProxy>();
    http_proxy->host = host;
    http_proxy->port = port;
    if (!user.empty() && !pwd.empty()) {
        http_proxy->username = user;
        http_proxy->password = pwd;
    }
    return http_proxy.release();
}

std::string HttpProxy::get_auth_str() const {
    const std::string credentials = username + ":" + password;
    // Base64 expands every 3 bytes to 4, plus room for padding and the terminator.
    std::string encoded((credentials.length() + 2) / 3 * 4 + 4, '\0');
    const size_t n =
        base64_encode(reinterpret_cast<const unsigned char *>(credentials.c_str()), credentials.length(), &encoded[0]);
    encoded.resize(n);
    return encoded;
}

// The host is written into the request line and the Host header, it must not be able to end either of them.
static bool is_valid_proxy_host(const std::string &host) {
    if (host.empty()) {
        return false;
    }
    for (unsigned char c : host) {
        if (c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '@') {
            return false;
        }
    }
    return true;
}

static const std::string &format_http_host(const std::string &host, std::string &bracketed) {
    if (host.find(':') != std::string::npos && network::Address::verify_ip(AF_INET6, host)) {
        bracketed.reserve(host.length() + 2);
        bracketed.push_back('[');
        bracketed.append(host);
        bracketed.push_back(']');
        return bracketed;
    }
    return host;
}

std::string format_http_authority(const std::string &host, int port, bool ssl) {
    std::string bracketed;
    const auto &name = format_http_host(host, bracketed);
    if (port == (ssl ? 443 : 80)) {
        return name;
    }
    return name + ":" + std::to_string(port);
}

size_t HttpProxy::pack(const String *send_buffer, const std::string &host_name) const {
    const bool same_host = target_host == host_name;
    if (!is_valid_proxy_host(target_host) || (!same_host && !is_valid_proxy_host(host_name))) {
        swoole_set_last_error(SW_ERROR_HTTP_PROXY_HANDSHAKE_FAILED);
        return 0;
    }
    std::string bracketed_target;
    std::string bracketed_host;
    const std::string &formatted_target = format_http_host(target_host, bracketed_target);
    const auto &formatted_host = same_host ? formatted_target : format_http_host(host_name, bracketed_host);
    std::string request = std_string::format(SW_HTTP_PROXY_FMT,
                                             (int) formatted_target.length(),
                                             formatted_target.c_str(),
                                             target_port,
                                             (int) formatted_host.length(),
                                             formatted_host.c_str(),
                                             target_port);
    if (!password.empty()) {
        request += "Proxy-Authorization: Basic " + get_auth_str() + "\r\n";
    }
    request += "\r\n";
    // Never send a truncated request.
    if (request.length() >= send_buffer->size) {
        swoole_set_last_error(SW_ERROR_HTTP_PROXY_HANDSHAKE_FAILED);
        return 0;
    }
    memcpy(send_buffer->str, request.c_str(), request.length() + 1);
    return request.length();
}

swHttpProxyResponseStatus HttpProxy::parse_response(const char *buf, size_t len, size_t *response_length) {
    if (len < sizeof("HTTP/1.x") - 1) {
        return SW_HTTP_PROXY_RESPONSE_WAIT;
    }
    // Check the version first so a non-HTTP peer fails without waiting for a complete status line.
    if (!SW_STR_ISTARTS_WITH(buf, len, "HTTP/1.1") && !SW_STR_ISTARTS_WITH(buf, len, "HTTP/1.0")) {
        return SW_HTTP_PROXY_RESPONSE_ERROR;
    }

    const char *status_line_end = swoole_strnstr(buf, len, SW_STRL("\r\n"));
    if (!status_line_end) {
        return SW_HTTP_PROXY_RESPONSE_WAIT;
    }

    const char *p = buf + sizeof("HTTP/1.x") - 1;
    while (p < status_line_end && isspace(static_cast<unsigned char>(*p))) {
        p++;
    }
    if (status_line_end - p < 3 || memcmp(p, "200", 3) != 0 ||
        (status_line_end - p > 3 && !isspace(static_cast<unsigned char>(p[3])))) {
        return SW_HTTP_PROXY_RESPONSE_ERROR;
    }

    const char *response_end = swoole_strnstr(buf, len, SW_STRL("\r\n\r\n"));
    if (!response_end) {
        return SW_HTTP_PROXY_RESPONSE_WAIT;
    }

    *response_length = response_end - buf + sizeof("\r\n\r\n") - 1;
    return SW_HTTP_PROXY_RESPONSE_READY;
}

namespace http_server {
//-----------------------------------------------------------------

bool MultipartHeader::append(std::string &buffer, const char *at, size_t length) {
    size_t header_length = name.length() + value.length();
    if (header_length > SW_HTTP_HEADER_MAX_SIZE || length > SW_HTTP_HEADER_MAX_SIZE - header_length) {
        swoole_error_log(SW_LOG_NOTICE, SW_ERROR_SERVER_INVALID_REQUEST, "multipart header is too large");
        return false;
    }
    buffer.append(at, length);
    return true;
}

bool close_upload_file(FILE *&fp, ssize_t *size) {
    bool success = !ferror(fp);
    if (fflush(fp) != 0) {
        success = false;
    }
    if (size) {
        *size = file_get_size(fileno(fp));
        success = *size >= 0 && success;
    }
    if (fclose(fp) != 0) {
        success = false;
    }
    fp = nullptr;
    if (!success) {
        swoole_sys_warning("failed to flush upload file");
    }
    return success;
}

bool collect_upload_tmpfiles(const char *request, size_t length, std::vector<std::string> *paths) {
    // The reactor rebuilds the request as headers, an empty line, then a body starting with "--boundary\r\n".
    const size_t header_length = simd::http_find_header_end(request, length);
    if (header_length == simd::not_found) {
        return false;
    }
    const char *body = request + header_length;
    const size_t body_length = length - header_length;
    auto *eol = static_cast<const char *>(memchr(body, '\r', body_length));
    if (!eol || eol - body <= 2 || body[0] != '-' || body[1] != '-') {
        return false;
    }

    struct Collector {
        MultipartHeader header;
        std::vector<std::string> *paths;
    } collector;
    collector.paths = paths;
    static const multipart_parser_settings settings = {
        [](multipart_parser *p, const char *at, size_t length) -> int {
            auto &header = static_cast<Collector *>(p->data)->header;
            return header.append(header.name, at, length) ? SW_OK : SW_ERR;
        },
        [](multipart_parser *p, const char *at, size_t length) -> int {
            auto &header = static_cast<Collector *>(p->data)->header;
            return header.append(header.value, at, length) ? SW_OK : SW_ERR;
        },
        [](multipart_parser *p) -> int {
            auto *collector = static_cast<Collector *>(p->data);
            auto &header = collector->header;
            if (SW_STRCASEEQ(header.name.c_str(), header.name.length(), SW_HTTP_UPLOAD_FILE)) {
                collector->paths->emplace_back(header.value);
            }
            header.clear();
            return SW_OK;
        },
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
    };
    // Only trusted preprocessed bodies may be scanned: field contents are never interpreted as headers.
    auto *parser = multipart_parser_init(body + 2, eol - body - 2, &settings);
    if (!parser) {
        return false;
    }
    parser->data = &collector;
    ssize_t n = multipart_parser_execute(parser, body, body_length);
    bool completed = n == (ssize_t) body_length && multipart_parser_is_complete(parser);
    multipart_parser_free(parser);
    return completed;
}

void remove_preprocessed_uploads(const DataHead &info, const char *data, size_t length) {
    if (info.type != SW_SERVER_EVENT_RECV_DATA || !(info.ext_flags & SW_HTTP_EXT_FLAG_UPLOAD_PREPROCESSED)) {
        return;
    }
    std::vector<std::string> paths;
    collect_upload_tmpfiles(data, length, &paths);
    for (const auto &path : paths) {
        unlink(path.c_str());
    }
}

static int multipart_on_header_field(multipart_parser *p, const char *at, size_t length) {
    auto *request = static_cast<Request *>(p->data);
    if (!request->form_data_->header.append(request->form_data_->header.name, at, length)) {
        return SW_ERR;
    }

    swoole_trace("header_field: at=%.*s, length=%lu", (int) length, at, length);
    return SW_OK;
}

static int multipart_on_header_value(multipart_parser *p, const char *at, size_t length) {
    swoole_trace("header_value: at=%.*s, length=%lu", (int) length, at, length);

    auto *request = static_cast<Request *>(p->data);
    return request->form_data_->header.append(request->form_data_->header.value, at, length) ? SW_OK : SW_ERR;
}

static int multipart_process_header(multipart_parser *p) {
    auto *request = static_cast<Request *>(p->data);
    auto *form_data = request->form_data_;
    const auto &header_name = form_data->header.name;
    const auto &header_value = form_data->header.value;

    if (SW_STRCASEEQ(header_name.c_str(), header_name.length(), SW_HTTP_UPLOAD_FILE)) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_SERVER_INVALID_REQUEST,
                         "Bad Request: the reserved header '%s' may not be sent by clients",
                         SW_HTTP_UPLOAD_FILE);
        return MPPE_ERROR;
    }

    size_t header_length = header_name.length() + header_value.length() + sizeof(": \r\n") - 1;
    if (header_length > request->max_length_ ||
        form_data->multipart_buffer_->length > request->max_length_ - header_length) {
        request->excepted = 1;
        request->too_large = 1;
        swoole_error_log(
            SW_LOG_NOTICE, SW_ERROR_SERVER_INVALID_REQUEST, "reconstructed multipart request is too large");
        return MPPE_PAUSED;
    }

    form_data->multipart_buffer_->append({header_name, ": ", header_value, SW_CRLF});

    if (SW_STRCASEEQ(header_name.c_str(), header_name.length(), "content-disposition")) {
        if (form_data->disposition_seen) {
            swoole_warning("duplicate multipart Content-Disposition");
            return MPPE_ERROR;
        }
        form_data->disposition_seen = true;
        ParseCookieCallback cb = [request, form_data, p](char *key, size_t key_len, char *value, size_t value_len) {
            if (SW_STRCASEEQ(key, key_len, "filename")) {
                if (SW_STREQ(value, value_len, "\"\"")) {
                    return false;
                }
                memcpy(form_data->upload_tmpfile->str,
                       form_data->upload_tmpfile_fmt_.c_str(),
                       form_data->upload_tmpfile_fmt_.length());
                form_data->upload_tmpfile->str[form_data->upload_tmpfile_fmt_.length()] = 0;
                form_data->upload_filesize = 0;
                int tmpfile = swoole_tmpfile(form_data->upload_tmpfile->str);
                if (tmpfile < 0) {
                    request->excepted = true;
                    request->unavailable = true;
                    return false;
                }

                FILE *fp = fdopen(tmpfile, "wb+");
                if (fp == nullptr) {
                    swoole_sys_warning("fopen(%s) failed", form_data->upload_tmpfile->str);
                    close(tmpfile);
                    unlink(form_data->upload_tmpfile->str);
                    request->excepted = true;
                    request->unavailable = true;
                    return false;
                }
                p->fp = fp;
                form_data->upload_tmpfile_paths_.emplace_back(form_data->upload_tmpfile->str);

                return false;
            }
            return true;
        };
        if (!parse_cookie(header_value.data(), header_value.length(), cb)) {
            swoole_error_log(
                SW_LOG_NOTICE, SW_ERROR_SERVER_INVALID_REQUEST, "multipart Content-Disposition is too large");
            return SW_ERR;
        }
        if (request->excepted) {
            return MPPE_PAUSED;
        }
    }

    return SW_OK;
}

static int multipart_on_header_value_complete(multipart_parser *p) {
    int result = multipart_process_header(p);
    static_cast<Request *>(p->data)->form_data_->header.clear();
    return result;
}

static int multipart_on_data(multipart_parser *p, const char *at, size_t length) {
    auto request = (Request *) p->data;
    auto form_data = request->form_data_;
    swoole_trace("on_data: length=%lu", length);

    if (!p->fp) {
        if (form_data->multipart_buffer_->length + length > request->max_length_) {
            request->excepted = 1;
            request->unavailable = 1;
            return MPPE_PAUSED;
        }
        form_data->multipart_buffer_->append(at, length);
        return 0;
    }

    form_data->upload_filesize += length;
    if (form_data->upload_filesize > form_data->upload_max_filesize) {
        request->excepted = 1;
        request->too_large = 1;
        return MPPE_PAUSED;
    }

    size_t n = fwrite(at, sizeof(char), length, p->fp);
    if (n != length) {
        fclose(p->fp);
        p->fp = nullptr;
        request->excepted = 1;
        request->unavailable = 1;
        swoole_sys_warning("failed to write upload file");
        return MPPE_PAUSED;
    }

    return 0;
}

static int multipart_on_header_complete(multipart_parser *p) {
    swoole_trace("on_header_complete");
    auto *request = static_cast<Request *>(p->data);
    auto *form_data = request->form_data_;
    if (p->fp) {
        form_data->multipart_buffer_->append({SW_HTTP_UPLOAD_FILE ": ", form_data->upload_tmpfile->str, SW_CRLF});
    } else {
        form_data->multipart_buffer_->append(SW_STRL(SW_CRLF));
    }
    return 0;
}

static int multipart_on_data_end(multipart_parser *p) {
    swoole_trace("on_data_end\n");
    auto *request = static_cast<Request *>(p->data);
    auto *form_data = request->form_data_;
    if (p->fp) {
        if (!close_upload_file(p->fp)) {
            request->excepted = 1;
            request->unavailable = 1;
            return MPPE_PAUSED;
        }
        form_data->multipart_buffer_->append(SW_STRL("\r\n" SW_HTTP_UPLOAD_FILE));
    }
    form_data->multipart_buffer_->append(SW_STRL("\r\n"));
    return 0;
}

static int multipart_on_part_begin(multipart_parser *p) {
    swoole_trace("on_part_begin");
    auto *request = static_cast<Request *>(p->data);
    auto *form_data = request->form_data_;
    form_data->disposition_seen = false;
    form_data->header.clear();
    form_data->multipart_buffer_->append({{p->boundary, p->boundary_length}, SW_CRLF});
    return 0;
}

static int multipart_on_body_end(multipart_parser *p) {
    auto *request = static_cast<Request *>(p->data);
    auto *form_data = request->form_data_;
    form_data->multipart_buffer_->append({{p->boundary, p->boundary_length}, "--"});

    request->content_length_ = form_data->multipart_buffer_->length - request->header_length_;
    request->tried_to_dispatch = 1;

#if 0
    /**
     * Replace content-length with the actual value
     */
    char *ptr = request->multipart_buffer_->str - (sizeof("\r\n\r\n") - 1);
    char *ptr_end = request->multipart_buffer_->str + (request->multipart_buffer_->length - (sizeof("\r\n\r\n") - 1));

    for (; ptr < ptr_end; ptr++) {
        if (SW_STR_ISTARTS_WITH(ptr, ptr_end - ptr, "Content-Length:")) {
            ptr += (sizeof("Content-Length:") - 1);
            // skip spaces
            while (*ptr == ' ') {
                ptr++;
            }
            break;
        }
    }

    std::string actual_content_length = std::to_string(request->content_length_);
    memcpy(ptr, actual_content_length.c_str(), actual_content_length.length());

    ptr += actual_content_length.length();
    SW_LOOP {
        if (*ptr == '\r') {
            break;
        } else {
            *ptr = ' ';
            ptr++;
        }
    }
#endif

    swoole_trace("end, buffer=%.*s", (int) form_data->multipart_buffer_->length, form_data->multipart_buffer_->str);

    return 0;
}

static constexpr multipart_parser_settings mt_parser_settings = {
    multipart_on_header_field,
    multipart_on_header_value,
    multipart_on_header_value_complete,
    multipart_on_data,
    multipart_on_part_begin,
    multipart_on_header_complete,
    multipart_on_data_end,
    multipart_on_body_end,
};

static thread_local char http_status_message[128];

// clang-format off
int list_of_status_code[128] = {
    100, 101, 102, 103,
    200, 201, 202, 203, 204, 205, 206, 207, 208, 226,
    300, 301, 302, 303, 304, 305, 306, 307, 308,
    400, 401, 402, 403, 404, 405, 406, 407, 408, 409,
    410, 411, 412, 413, 414, 415, 416, 417, 418, 421,
    422, 423, 424, 425, 426, 428, 429, 431, 451,
    500, 501, 502, 503, 504, 505, 506, 507, 508, 510, 511,
    -1,
};
// clang-format on

const char *get_status_message(int code) {
    switch (code) {
    case 100:
        return "100 Continue";
    case 101:
        return "101 Switching Protocols";
    case 102:
        return "102 Processing";
    case 103:
        return "103 Early Hints";
    case 201:
        return "201 Created";
    case 202:
        return "202 Accepted";
    case 203:
        return "203 Non-Authoritative Information";
    case 204:
        return "204 No Content";
    case 205:
        return "205 Reset Content";
    case 206:
        return "206 Partial Content";
    case 207:
        return "207 Multi-Status";
    case 208:
        return "208 Already Reported";
    case 226:
        return "226 IM Used";
    case 300:
        return "300 Multiple Choices";
    case 301:
        return "301 Moved Permanently";
    case 302:
        return "302 Found";
    case 303:
        return "303 See Other";
    case 304:
        return "304 Not Modified";
    case 305:
        return "305 Use Proxy";
    case 306:
        return "306 (Unused)";
    case 307:
        return "307 Temporary Redirect";
    case 308:
        return "308 Permanent Redirect";
    case 400:
        return "400 Bad Request";
    case 401:
        return "401 Unauthorized";
    case 402:
        return "402 Payment Required";
    case 403:
        return "403 Forbidden";
    case 404:
        return "404 Not Found";
    case 405:
        return "405 Method Not Allowed";
    case 406:
        return "406 Not Acceptable";
    case 407:
        return "407 Proxy Authentication Required";
    case 408:
        return "408 Request Timeout";
    case 409:
        return "409 Conflict";
    case 410:
        return "410 Gone";
    case 411:
        return "411 Length Required";
    case 412:
        return "412 Precondition Failed";
    case 413:
        return "413 Payload Too Large";
    case 414:
        return "414 URI Too Long";
    case 415:
        return "415 Unsupported Media Type";
    case 416:
        return "416 Range Not Satisfiable";
    case 417:
        return "417 Expectation Failed";
    case 418:
        return "418 I'm a teapot";
    case 421:
        return "421 Misdirected Request";
    case 422:
        return "422 Unprocessable Entity";
    case 423:
        return "423 Locked";
    case 424:
        return "424 Failed Dependency";
    case 425:
        return "425 Too Early";
    case 426:
        return "426 Upgrade Required";
    case 428:
        return "428 Precondition Required";
    case 429:
        return "429 Too Many Requests";
    case 431:
        return "431 Request Header Fields Too Large";
    case 451:
        return "451 Unavailable For Legal Reasons";
    case 500:
        return "500 Internal Server Error";
    case 501:
        return "501 Not Implemented";
    case 502:
        return "502 Bad Gateway";
    case 503:
        return "503 Service Unavailable";
    case 504:
        return "504 Gateway Timeout";
    case 505:
        return "505 HTTP Version Not Supported";
    case 506:
        return "506 Variant Also Negotiates";
    case 507:
        return "507 Insufficient Storage";
    case 508:
        return "508 Loop Detected";
    case 510:
        return "510 Not Extended";
    case 511:
        return "511 Network Authentication Required";
    case 200:
    case 0:
        return "200 OK";
    default:
        sw_snprintf(http_status_message, sizeof(http_status_message), "%d Unknown Status", code);
        return http_status_message;
    }
}

bool parse_cookie(const char *at, size_t length, const ParseCookieCallback &cb) {
    char *value;
    const char *separator = ";\0";
    size_t key_len = 0;
    char *strtok_buf = nullptr;

    if (length >= sw_tg_buffer()->size) {
        return false;
    }
    char *_c = sw_tg_buffer()->str;
    memcpy(_c, at, length);
    _c[length] = '\0';

    char *key = strtok_r(_c, separator, &strtok_buf);
    while (key) {
        size_t value_len;
        value = strchr(key, '=');

        while (isspace(*key)) {
            key++;
        }

        if (key == value || *key == '\0') {
            goto next_cookie;
        }

        if (value) {
            *value++ = '\0';
            value_len = strlen(value);
        } else {
            value = (char *) "";
            value_len = 0;
        }

        key_len = strlen(key);
        if (!cb(key, key_len, value, value_len)) {
            break;
        }
    next_cookie:
        key = strtok_r(nullptr, separator, &strtok_buf);
    }
    return true;
}

bool parse_multipart_boundary(
    const char *at, size_t length, size_t offset, char **out_boundary_str, int *out_boundary_len) {
    while (offset < length) {
        if (at[offset] == ' ' || at[offset] == ';') {
            offset++;
            continue;
        }

        if (offset + sizeof("boundary=") - 1 <= length &&
            SW_STR_ISTARTS_WITH(at + offset, length - offset, "boundary=")) {
            offset += sizeof("boundary=") - 1;
            break;
        }

        void *delimiter = memchr((void *) (at + offset), ';', length - offset);
        if (delimiter == nullptr) {
            return false;
        } else {
            offset += (const char *) delimiter - (at + offset);
        }
    }

    if (offset >= length) {
        return false;
    }

    int boundary_len = length - offset;
    char *boundary_str = (char *) at + offset;
    // find eof of boundary
    if (boundary_len > 0) {
        // find ';'
        char *semicolon = (char *) memchr(boundary_str, ';', boundary_len);
        if (semicolon) {
            boundary_len = semicolon - boundary_str;
        }
    }
    if (boundary_len <= 0) {
        return false;
    }
    // trim '"'
    if (boundary_len >= 2 && boundary_str[0] == '"' && boundary_str[boundary_len - 1] == '"') {
        boundary_str++;
        boundary_len -= 2;
        if (boundary_len <= 0) {
            return false;
        }
    }
    // RFC 2046 section 5.1.1: a boundary is 1 to 70 characters
    if (boundary_len > BOUNDARY_MAX_LEN) {
        return false;
    }
    *out_boundary_str = boundary_str;
    *out_boundary_len = boundary_len;

    return true;
}

static constexpr int url_hex_value(unsigned char c) {
    return c >= '0' && c <= '9'   ? c - '0'
           : c >= 'A' && c <= 'F' ? c - 'A' + 10
           : c >= 'a' && c <= 'f' ? c - 'a' + 10
                                  : -1;
}

static constexpr bool url_is_unreserved(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-' || c == '.' ||
           c == '_' || c == '~';
}

/* return value: length of decoded string */
size_t url_decode(char *str, size_t len) {
    char *dest = str;
    char *data = str;

    while (len > 0) {
        if (*data == '%' && len >= 3) {
            const int high = url_hex_value(static_cast<unsigned char>(data[1]));
            const int low = url_hex_value(static_cast<unsigned char>(data[2]));
            if (high >= 0 && low >= 0) {
                *dest++ = static_cast<char>((high << 4) | low);
                data += 3;
                len -= 3;
                continue;
            }
        }
        *dest++ = *data == '+' ? ' ' : *data;
        data++;
        len--;
    }
    *dest = '\0';

    return dest - str;
}

char *url_encode(const char *str, size_t len) {
    static constexpr char hexchars[] = "0123456789ABCDEF";
    if (sw_unlikely(len > (std::numeric_limits<size_t>::max() - 1) / 3)) {
        errno = EOVERFLOW;
        return nullptr;
    }

    size_t encoded_length = len;
    for (size_t i = 0; i < len; i++) {
        if (!url_is_unreserved(static_cast<unsigned char>(str[i]))) {
            encoded_length += 2;
        }
    }

    auto *ret = static_cast<char *>(sw_malloc(encoded_length + 1));
    if (sw_unlikely(!ret)) {
        return nullptr;
    }

    char *dest = ret;
    for (size_t i = 0; i < len; i++) {
        const auto c = static_cast<unsigned char>(str[i]);
        if (url_is_unreserved(c)) {
            *dest++ = static_cast<char>(c);
        } else {
            *dest++ = '%';
            *dest++ = hexchars[c >> 4];
            *dest++ = hexchars[c & 15];
        }
    }
    *dest = '\0';

    return ret;
}

int Request::get_protocol() {
    char *p = buffer_->str;
    char *pe = p + buffer_->length;
    size_t target_end;

    if (buffer_->length < (sizeof("GET / HTTP/1.x\r\n") - 1)) {
        return SW_ERR;
    }

    // HTTP Method
    SW_LOOP_N(sizeof(http_methods) / sizeof(http_methods[0]) - 1) {
        const auto &candidate = http_methods[i];
        const size_t n = candidate.length;
        if (*p == candidate.name[0] && memcmp(p, candidate.name, n) == 0) {
            method = i + 1;
            p += n;
            goto _found_method;
        }
    }
    // HTTP2 Connection Preface
    if (memcmp(p, SW_STRL("PRI")) == 0) {
        method = SW_HTTP_PRI;
        if (buffer_->length >= (sizeof(SW_HTTP2_PRI_STRING) - 1) && memcmp(p, SW_STRL(SW_HTTP2_PRI_STRING)) == 0) {
            buffer_->offset = sizeof(SW_HTTP2_PRI_STRING) - 1;
            return SW_OK;
        } else {
            goto _excepted;
        }
    } else {
    _excepted:
        excepted = 1;
        return SW_ERR;
    }

    // HTTP Version
_found_method:
    while (p < pe && *p == ' ') {
        p++;
    }
    if (p == pe) {
        goto _incomplete;
    }
    url_offset_ = p - buffer_->str;
    // The first byte starts the target, matching the existing state machine.
    target_end = simd::http_find_request_target_end(p + 1, pe - p - 1);
    if (target_end == simd::not_found) {
        goto _incomplete;
    }
    p += target_end + 1;
    if (*p != ' ') {
        goto _excepted;
    }
    url_length_ = p - buffer_->str - url_offset_;
    do {
        p++;
    } while (p < pe && *p == ' ');
    if (pe - p < static_cast<ptrdiff_t>(sizeof("HTTP/1.x") - 1)) {
        goto _incomplete;
    }
    if (memcmp(p, SW_STRL("HTTP/1.1")) == 0) {
        version = SW_HTTP_VERSION_11;
        goto _end;
    }
    if (memcmp(p, SW_STRL("HTTP/1.0")) == 0) {
        version = SW_HTTP_VERSION_10;
        goto _end;
    }
    goto _excepted;
_incomplete:
    // The request line is incomplete; parse it again when more data arrives.
    method = 0;
    return SW_ERR;
_end:
    p += sizeof("HTTP/1.x") - 1;
    request_line_length_ = buffer_->offset = p - buffer_->str;
    return SW_OK;
}

/**
 * RFC 9110 8.6: 1*DIGIT surrounded by optional whitespace. Unlike strtoull(), signs, hex prefixes,
 * trailing garbage and overflow are rejected, so a front proxy and this server cannot frame the body differently.
 */
bool parse_decimal_u64(const char *p, const char *pe, uint64_t *out) {
    while (p < pe && (*p == ' ' || *p == '\t')) {
        p++;
    }
    const char *digits = p;
    uint64_t value = 0;
    while (p < pe && *p >= '0' && *p <= '9') {
        const unsigned digit = *p - '0';
        if (value > (UINT64_MAX - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
        p++;
    }
    if (p == digits) {
        return false;
    }
    while (p < pe && (*p == ' ' || *p == '\t')) {
        p++;
    }
    if (p != pe) {
        return false;
    }
    *out = value;
    return true;
}

/**
 * simple get headers info
 */
void Request::parse_header_info() {
    // header field start
    char *p = buffer_->str + request_line_length_ + (sizeof("\r\n") - 1);
    // point-end: start + strlen(all-header) without strlen("\r\n\r\n")
    char *pe = buffer_->str + header_length_ - (sizeof("\r\n\r\n") - 1);
    bool transfer_encoding = false;
    bool chunked_seen = false;
    bool after_chunked = false;

    for (; p < pe;) {
        if (*(p - 1) == '\n' && *(p - 2) == '\r') {
            if (SW_STR_ISTARTS_WITH(p, pe - p, "Content-Length:")) {
                // strlen("Content-Length:")
                p += (sizeof("Content-Length:") - 1);
                // Repeated identical values are allowed, conflicting ones are not.
                const char *line_end = static_cast<const char *>(memchr(p, '\r', pe - p));
                uint64_t value;
                if (!parse_decimal_u64(p, line_end ? line_end : pe, &value) ||
                    (known_length && content_length_ != value)) {
                    excepted = 1;
                    return;
                }
                content_length_ = value;
                known_length = 1;
            } else if (SW_STR_ISTARTS_WITH(p, pe - p, "Connection:")) {
                // strlen("Connection:")
                p += (sizeof("Connection:") - 1);
                // skip OWS
                while (p < pe && (*p == ' ' || *p == '\t')) {
                    p++;
                }
                if (SW_STR_ISTARTS_WITH(p, pe - p, "keep-alive")) {
                    keep_alive = 1;
                }
            } else if (SW_STR_ISTARTS_WITH(p, pe - p, "Transfer-Encoding:")) {
                // strlen("Transfer-Encoding:")
                p += (sizeof("Transfer-Encoding:") - 1);
                char *value_end = (char *) memchr(p, '\r', pe - p + 1);
                transfer_encoding = true;
                while (true) {
                    while (p < value_end && (*p == ' ' || *p == '\t')) {
                        p++;
                    }
                    char *coding = p;
                    while (p < value_end && *p != ',') {
                        p++;
                    }
                    const size_t coding_length = rtrim_ows(coding, p - coding);
                    if (chunked_seen) {
                        after_chunked = true;
                    }
                    if (SW_STRCASEEQ(coding, coding_length, "chunked")) {
                        chunked_seen = true;
                    }
                    if (p == value_end) {
                        break;
                    }
                    p++;
                }
                p = value_end;
            } else if (SW_STR_ISTARTS_WITH(p, pe - p, "Content-Type:")) {
                delete form_data_;
                form_data_ = nullptr;
                p += (sizeof("Content-Type:") - 1);
                while (p < pe && (*p == ' ' || *p == '\t')) {
                    p++;
                }
                if (SW_STR_ISTARTS_WITH(p, pe - p, "multipart/form-data")) {
                    form_data_ = new FormData();
                    form_data_->multipart_boundary_buf = p + (sizeof("multipart/form-data") - 1);
                    // The buffer is not a C string: a NUL before the line end must not end the search.
                    // `pe` points at the CR of the terminating CRLFCRLF, so the search always succeeds.
                    const char *value_end = static_cast<const char *>(memchr(p, '\r', pe - p + 1));
                    form_data_->multipart_boundary_len =
                        rtrim_ows(form_data_->multipart_boundary_buf, value_end - form_data_->multipart_boundary_buf);
                }
            }
        }
        // Only line starts need classification. Skip ignored values in one
        // bounded search; a bare LF does not establish a CRLF header boundary.
        const char *newline = static_cast<const char *>(memchr(p, '\n', pe - p));
        if (!newline) {
            break;
        }
        p = const_cast<char *>(newline) + 1;
    }

    if (transfer_encoding) {
        chunked = chunked_seen && !after_chunked;
        if (!chunked) {
            excepted = 1;
        }
    }
    header_parsed = 1;
}

bool Request::init_multipart_parser(const Server *server) {
    char *boundary_str;
    int boundary_len;
    if (!parse_multipart_boundary(
            form_data_->multipart_boundary_buf, form_data_->multipart_boundary_len, 0, &boundary_str, &boundary_len)) {
        delete form_data_;
        form_data_ = nullptr;
        return false;
    }

    form_data_->multipart_parser_ = multipart_parser_init(boundary_str, boundary_len, &mt_parser_settings);
    if (!form_data_->multipart_parser_) {
        swoole_warning("multipart_parser_init() failed");
        delete form_data_;
        form_data_ = nullptr;
        return false;
    }
    form_data_->multipart_parser_->data = this;

    auto tmp_buffer = new String(SW_BUFFER_SIZE_BIG);
    tmp_buffer->append(buffer_->str + header_length_, buffer_->length - header_length_);
    form_data_->multipart_buffer_ = buffer_;
    form_data_->multipart_buffer_->length = header_length_;
    buffer_ = tmp_buffer;
    form_data_->upload_tmpfile_fmt_ = server->upload_tmp_dir + "/swoole.upfile.XXXXXX";
    form_data_->upload_tmpfile = new String(form_data_->upload_tmpfile_fmt_);
    form_data_->upload_max_filesize = server->upload_max_filesize;

    return true;
}

void Request::destroy_multipart_parser() {
    if (form_data_->multipart_buffer_) {
        delete buffer_;
        buffer_ = form_data_->multipart_buffer_;
        form_data_->multipart_buffer_ = nullptr;
    }
    if (form_data_->multipart_parser_) {
        if (form_data_->multipart_parser_->fp) {
            fclose(form_data_->multipart_parser_->fp);
        }
        multipart_parser_free(form_data_->multipart_parser_);
        form_data_->multipart_parser_ = nullptr;
    }
    delete form_data_->upload_tmpfile;
    form_data_->upload_tmpfile = nullptr;
    // Keep temporary-file ownership until dispatch succeeds or the request is destroyed.
}

bool Request::parse_multipart_data(String *buffer) {
    excepted = 0;
    ssize_t n = multipart_parser_execute(form_data_->multipart_parser_, buffer->str, buffer->length);
    swoole_trace("multipart_parser_execute: buffer->length=%lu, n=%lu\n", buffer->length, n);
    if (n < 0) {
        int l_error =
            multipart_parser_error_msg(form_data_->multipart_parser_, sw_tg_buffer()->str, sw_tg_buffer()->size);
        swoole_error_log(SW_LOG_NOTICE,
                         SW_ERROR_SERVER_INVALID_REQUEST,
                         "parse multipart body failed, reason: %.*s",
                         l_error,
                         sw_tg_buffer()->str);
        return false;
    }
    // Bound framing and upload metadata once per receive chunk, allowing temporary overshoot within this chunk.
    if (form_data_->multipart_buffer_->length > max_length_) {
        excepted = 1;
        too_large = 1;
        swoole_error_log(
            SW_LOG_NOTICE, SW_ERROR_SERVER_INVALID_REQUEST, "reconstructed multipart request is too large");
        return true;
    }
    if ((size_t) n != buffer->length) {
        swoole_error_log(SW_LOG_NOTICE,
                         SW_ERROR_SERVER_INVALID_REQUEST,
                         "parse multipart body failed, %zu/%zu bytes processed",
                         n,
                         buffer->length);
        return excepted;
    }
    form_data_->multipart_body_length_ += buffer->length;
    buffer->clear();
    return true;
}

Request::~Request() {
    if (form_data_) {
        destroy_multipart_parser();
        for (const auto &tmpfile : form_data_->upload_tmpfile_paths_) {
            unlink(tmpfile.c_str());
        }
        delete form_data_;
    }
}

bool Request::has_expect_header() const {
    char *buf = buffer_->str;
    size_t len = buffer_->length;

    char *pe = buf + len;

    for (char *p = buf; p < pe; p++) {
        if (*p == '\r' && (size_t) (pe - p) > sizeof("\r\nExpect")) {
            p += 2;
            if (SW_STR_ISTARTS_WITH(p, pe - p, "Expect:")) {
                p += sizeof("Expect:") - 1;
                while (p < pe && (*p == ' ' || *p == '\t')) {
                    p++;
                }
                if (SW_STR_ISTARTS_WITH(p, pe - p, "100-continue")) {
                    return true;
                } else {
                    return false;
                }
            } else {
                p++;
            }
        }
    }
    return false;
}

int Request::get_header_length() {
    if (buffer_->offset > buffer_->length) {
        return SW_ERR;
    }
    const size_t remaining = buffer_->length - buffer_->offset;
    if (remaining < 4) {
        return SW_ERR;
    }
    const size_t end = simd::http_find_header_end(buffer_->str + buffer_->offset, remaining);
    if (end != simd::not_found) {
        header_length_ = buffer_->offset = buffer_->offset + end;
        return SW_OK;
    }
    // A fragmented terminator may start in any of the last three bytes.
    buffer_->offset = buffer_->length - 3;
    return SW_ERR;
}

static bool is_http_token_char(unsigned char c) {
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
        return true;
    }
    switch (c) {
    case '!':
    case '#':
    case '$':
    case '%':
    case '&':
    case '\'':
    case '*':
    case '+':
    case '-':
    case '.':
    case '^':
    case '_':
    case '`':
    case '|':
    case '~':
        return true;
    default:
        return false;
    }
}

static bool is_http_quoted_char(unsigned char c) {
    return c == '\t' || (c >= 0x20 && c != 0x7f && c != '"' && c != '\\');
}

static bool is_http_quoted_pair_char(unsigned char c) {
    return c == '\t' || (c >= 0x20 && c != 0x7f);
}

static ChunkSizeResult parse_chunk_size(const char *p, const char *pe, size_t max_length, size_t *chunk_length) {
    size_t length = 0;
    const char *start = p;

    while (p < pe) {
        unsigned char c = *p;
        uint8_t digit;
        if (c >= '0' && c <= '9') {
            digit = c - '0';
        } else if (c >= 'a' && c <= 'f') {
            digit = c - 'a' + 10;
        } else if (c >= 'A' && c <= 'F') {
            digit = c - 'A' + 10;
        } else {
            break;
        }
        if (digit > max_length || length > (max_length - digit) / 16) {
            return CHUNK_SIZE_TOO_LARGE;
        }
        length = length * 16 + digit;
        p++;
    }

    if (p == start) {
        return CHUNK_SIZE_MALFORMED;
    }

    while (p < pe) {
        if (*p++ != ';') {
            return CHUNK_SIZE_MALFORMED;
        }

        const char *name = p;
        while (p < pe && is_http_token_char(*p)) {
            p++;
        }
        if (p == name) {
            return CHUNK_SIZE_MALFORMED;
        }
        if (p == pe) {
            break;
        }
        if (*p != '=') {
            continue;
        }

        p++;
        if (p == pe) {
            return CHUNK_SIZE_MALFORMED;
        }
        if (*p == '"') {
            bool closed = false;
            for (p++; p < pe; p++) {
                unsigned char c = *p;
                if (c == '"') {
                    closed = true;
                    p++;
                    break;
                }
                if (c == '\\') {
                    if (++p == pe || !is_http_quoted_pair_char(*p)) {
                        return CHUNK_SIZE_MALFORMED;
                    }
                } else if (!is_http_quoted_char(c)) {
                    return CHUNK_SIZE_MALFORMED;
                }
            }
            if (!closed) {
                return CHUNK_SIZE_MALFORMED;
            }
        } else {
            const char *value = p;
            while (p < pe && is_http_token_char(*p)) {
                p++;
            }
            if (p == value) {
                return CHUNK_SIZE_MALFORMED;
            }
        }
    }

    *chunk_length = length;
    return CHUNK_SIZE_OK;
}

int Request::get_chunked_body_length() {
    const char *buffer = buffer_->str;
    const char *pe = buffer + buffer_->length;
    const size_t chunk_data_end_length = sizeof("\r\n") - 1 + sizeof(SW_HTTP_CHUNK_EOF) - 1;
    const size_t trailer_end_length = sizeof("\r\n") - 1;

    if (chunk_offset_ == 0) {
        // clean() leaves zero as the uninitialized offset, and the header has been parsed here.
        chunk_offset_ = chunk_scan_offset_ = header_length_;
    }

    while (true) {
        if (chunk_state_ == CHUNK_STATE_DATA) {
            if (chunk_offset_ > buffer_->length || chunk_length_ > buffer_->length - chunk_offset_) {
                return SW_ERR;
            }
            size_t chunk_end = chunk_offset_ + chunk_length_;
            if (chunk_end == buffer_->length) {
                return SW_ERR;
            }
            if (buffer[chunk_end] != '\r') {
                excepted = 1;
                return SW_ERR;
            }
            if (chunk_end + 1 == buffer_->length) {
                return SW_ERR;
            }
            if (buffer[chunk_end + 1] != '\n') {
                excepted = 1;
                return SW_ERR;
            }
            chunk_offset_ = chunk_scan_offset_ = chunk_end + 2;
            chunk_length_ = 0;
            chunk_state_ = CHUNK_STATE_SIZE;
            continue;
        }

        const char *p = buffer + chunk_scan_offset_;
        const char *line_start = buffer + chunk_offset_;
        while (p < pe && *p != '\r') {
            if (*p == '\n') {
                excepted = 1;
                return SW_ERR;
            }
            p++;
        }
        if (p == pe) {
            chunk_scan_offset_ = p - buffer;
            return SW_ERR;
        }
        if (p + 1 == pe) {
            chunk_scan_offset_ = p - buffer;
            return SW_ERR;
        }
        if (p[1] != '\n') {
            excepted = 1;
            return SW_ERR;
        }

        const char *line_end = p;
        p += 2;
        chunk_offset_ = chunk_scan_offset_ = p - buffer;

        if (chunk_state_ == CHUNK_STATE_TRAILER) {
            if (chunk_offset_ > max_length_) {
                too_large = 1;
                return SW_ERR;
            }
            if (line_end == line_start) {
                known_length = 1;
                content_length_ = chunk_offset_ - header_length_;
                return SW_OK;
            }
            continue;
        }

        ChunkSizeResult result = parse_chunk_size(line_start, line_end, max_length_, &chunk_length_);
        if (result == CHUNK_SIZE_TOO_LARGE) {
            too_large = 1;
            return SW_ERR;
        }
        if (result != CHUNK_SIZE_OK) {
            excepted = 1;
            return SW_ERR;
        }
        swoole_trace_log(SW_TRACE_HTTP,
                         "chunk_length=%zu, chunk_len_str=%.*s\n",
                         chunk_length_,
                         (int) (line_end - line_start),
                         line_start);

        if (chunk_length_ == 0) {
            chunk_state_ = CHUNK_STATE_TRAILER;
            if (chunk_offset_ > max_length_ || max_length_ - chunk_offset_ < trailer_end_length) {
                too_large = 1;
                return SW_ERR;
            }
        } else {
            chunk_state_ = CHUNK_STATE_DATA;
            if (chunk_offset_ > max_length_ || max_length_ - chunk_offset_ < chunk_data_end_length ||
                chunk_length_ > max_length_ - chunk_offset_ - chunk_data_end_length) {
                too_large = 1;
                return SW_ERR;
            }
        }
    }
}

void detail::find_headers(const char *p, size_t length, std::initializer_list<HeaderField *> fields) {
    const char *end = p + length;
    const char *line_end = swoole_strnstr(p, end - p, SW_STRL("\r\n"));
    size_t remaining = fields.size();
    while (line_end) {
        p = line_end + 2;
        line_end = swoole_strnstr(p, end - p, SW_STRL("\r\n"));
        if (!line_end || line_end == p) {
            break;
        }
        const char *colon = static_cast<const char *>(memchr(p, ':', line_end - p));
        if (!colon) {
            continue;
        }
        for (auto *field : fields) {
            if (field->value || !swoole_strcaseeq(p, colon - p, field->name, field->name_length)) {
                continue;
            }
            const char *value = colon + 1;
            while (value < line_end && (*value == ' ' || *value == '\t')) {
                ++value;
            }
            field->value = value;
            field->value_length = rtrim_ows(value, line_end - value);
            if (--remaining == 0) {
                return;
            }
            break;
        }
    }
}

void detail::find_headers(const Request &request, std::initializer_list<HeaderField *> fields) {
    if (request.header_length_ > request.request_line_length_) {
        find_headers(request.buffer_->str + request.request_line_length_,
                     request.header_length_ - request.request_line_length_,
                     fields);
    }
}

std::string Request::get_header(const char *name) const {
    detail::HeaderField field(name);
    detail::find_headers(*this, {&field});
    return field.str();
}

int get_method(const char *method_str, size_t method_len) {
    int i = 0;
    for (; i < SW_HTTP_PRI; i++) {
        if (swoole_streq(http_methods[i].name, http_methods[i].length, method_str, method_len)) {
            return i + 1;
        }
    }
    return -1;
}

const char *get_method_string(int method) {
    if (method <= 0 || method > SW_HTTP_PRI) {
        return nullptr;
    }
    return http_methods[method - 1].name;
}

#ifndef _WIN32
int dispatch_request(Server *serv, const Protocol *proto, Socket *_socket, const RecvData *rdata) {
    if (serv->is_unavailable()) {
        _socket->send(SW_STRL(SW_HTTP_SERVICE_UNAVAILABLE_PACKET), 0);
        return SW_ERR;
    }
    return Server::dispatch_task(proto, _socket, rdata);
}
#endif

//-----------------------------------------------------------------
static void protocol_status_error(Socket *socket, const Connection *conn) {
    swoole_error_log(SW_LOG_WARNING,
                     SW_ERROR_PROTOCOL_ERROR,
                     "unexpected protocol status of session#%" PRId64 "<%s:%d>",
                     conn->session_id,
                     conn->info.get_addr(),
                     conn->info.get_port());
}

ssize_t get_package_length(const Protocol *protocol, Socket *socket, PacketLength *pl) {
    auto *conn = static_cast<Connection *>(socket->object);
    if (conn->is_websocket_active()) {
        return websocket::get_package_length(protocol, socket, pl);
    } else if (conn->http2_stream) {
        return http2::get_frame_length(protocol, socket, pl);
    } else {
        protocol_status_error(socket, conn);
        return SW_ERR;
    }
}

uint8_t get_package_length_size(Socket *socket) {
    auto *conn = (Connection *) socket->object;
    if (conn->is_websocket_active()) {
        return SW_WEBSOCKET_FRAME_HEADER_SIZE;
    } else if (conn->http2_stream) {
        return SW_HTTP2_FRAME_HEADER_SIZE;
    } else {
        protocol_status_error(socket, conn);
        return 0;
    }
}

#ifndef _WIN32
int dispatch_frame(const Protocol *proto, Socket *socket, const RecvData *rdata) {
    auto *conn = (Connection *) socket->object;
    if (conn->is_websocket_active()) {
        return websocket::dispatch_frame(proto, socket, rdata);
    } else if (conn->http2_stream) {
        return Server::dispatch_task(proto, socket, rdata);
    } else {
        protocol_status_error(socket, conn);
        return SW_ERR;
    }
}
#endif  // _WIN32
}  // namespace http_server
}  // namespace swoole
