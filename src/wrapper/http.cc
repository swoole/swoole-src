/**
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
#include "swoole_server.h"

#include "swoole_llhttp.h"
#include "thirdparty/multipart_parser.h"

namespace swoole {
namespace http_server {

static int http_request_on_url(llhttp_t *parser, const char *at, size_t length);
static int http_request_on_body(llhttp_t *parser, const char *at, size_t length);
static int http_request_on_header_field(llhttp_t *parser, const char *at, size_t length);
static int http_request_on_header_value(llhttp_t *parser, const char *at, size_t length);
static int http_request_on_headers_complete(llhttp_t *parser);
static int http_request_message_complete(llhttp_t *parser);

static int multipart_body_on_header_field(multipart_parser *p, const char *at, size_t length);
static int multipart_body_on_header_value(multipart_parser *p, const char *at, size_t length);
static int multipart_body_on_header_value_complete(multipart_parser *p);
static int multipart_body_on_data(multipart_parser *p, const char *at, size_t length);
static int multipart_body_on_header_complete(multipart_parser *p);
static int multipart_body_on_data_end(multipart_parser *p);

// clang-format off
static constexpr llhttp_settings_t http_parser_settings =
{
    nullptr,                                // on_message_begin
    nullptr,                                // on_protocol
    http_request_on_url,                    // on_url
    nullptr,                                // on_status
    nullptr,                                // on_method
    nullptr,                                // on_version
    http_request_on_header_field,           // on_header_field
    http_request_on_header_value,           // on_header_value
    nullptr,                                // on_chunk_extension_name
    nullptr,                                // on_chunk_extension_value
    http_request_on_headers_complete,       // on_headers_complete
    http_request_on_body,                   // on_body
    http_request_message_complete,          // on_message_complete
    nullptr,                                // on_protocol_complete
    nullptr,                                // on_url_complete
    nullptr,                                // on_status_complete
    nullptr,                                // on_method_complete
    nullptr,                                // on_version_complete
    nullptr,                                // on_header_field_complete
    nullptr,                                // on_header_value_complete
    nullptr,                                // on_chunk_extension_name_complete
    nullptr,                                // on_chunk_extension_value_complete
    nullptr,                                // on_chunk_header
    nullptr,                                // on_chunk_complete
    nullptr,                                // on_reset
};

static  constexpr multipart_parser_settings mt_parser_settings = {
    multipart_body_on_header_field,
    multipart_body_on_header_value,
    multipart_body_on_header_value_complete,
    multipart_body_on_data,
    nullptr,
    multipart_body_on_header_complete,
    multipart_body_on_data_end,
    nullptr,
};
// clang-format on

struct ContextImpl {
    llhttp_t parser;
    multipart_parser *mt_parser = nullptr;

    std::string current_header_name;
    MultipartHeader part_header;
    std::vector<std::string> upload_tmpfile_paths;
    bool upload_files_collected = false;
    bool disposition_seen = false;
    std::string current_form_data_name;
    bool current_part_is_file = false;
    bool upload_preprocessed = false;
    String *form_data_buffer = nullptr;

    bool completed = false;
    bool is_beginning = true;

    void destroy_multipart_parser() {
        if (mt_parser) {
            if (mt_parser->fp) {
                fclose(mt_parser->fp);
            }
            multipart_parser_free(mt_parser);
            mt_parser = nullptr;
        }
        delete form_data_buffer;
        form_data_buffer = nullptr;
    }

    ~ContextImpl() {
        destroy_multipart_parser();
        for (const auto &path : upload_tmpfile_paths) {
            unlink(path.c_str());
        }
    }

    bool parse(Context &ctx, const char *at, size_t length) {
        swoole_llhttp_parser_init(&parser, HTTP_REQUEST, static_cast<void *>(&ctx));
        swoole_llhttp_parser_execute(&parser, &http_parser_settings, at, length);
        return parser.error == HPE_OK && completed;
    }
};

static int http_request_on_url(llhttp_t *parser, const char *at, size_t length) {
    const char *query_start = (const char *) memchr(at, '?', length);
    size_t path_len = query_start ? (size_t) (query_start - at) : length;

    auto *ctx = static_cast<Context *>(parser->data);
    ctx->request_path = std::string(at, path_len);

    if (!query_start || (length - path_len) <= 1) {
        return 0;
    }

    const char *query_str = query_start + 1;
    size_t query_len = length - path_len - 1;
    ctx->query_string = std::string(query_str, query_len);
    return 0;
}

static int http_request_on_header_field(llhttp_t *parser, const char *at, size_t length) {
    auto *ctx = static_cast<Context *>(parser->data);
    ctx->impl->current_header_name = std::string(at, length);
    return 0;
}

static int http_request_on_header_value(llhttp_t *parser, const char *at, size_t length) {
    auto *ctx = static_cast<Context *>(parser->data);
    length = rtrim_ows(at, length);
    ContextImpl *impl = ctx->impl;
    ctx->headers[impl->current_header_name] = std::string(at, length);

    if ((parser->method == HTTP_POST || parser->method == HTTP_PUT || parser->method == HTTP_DELETE ||
         parser->method == HTTP_PATCH) &&
        SW_STRCASEEQ(impl->current_header_name.c_str(), impl->current_header_name.length(), "content-type")) {
        ctx->post_form_urlencoded = false;
        impl->destroy_multipart_parser();
        if (SW_STR_ISTARTS_WITH(at, length, "application/x-www-form-urlencoded")) {
            ctx->post_form_urlencoded = true;
        } else if (SW_STR_ISTARTS_WITH(at, length, "multipart/form-data")) {
            size_t offset = sizeof("multipart/form-data") - 1;
            char *boundary_str;
            int boundary_len;
            if (!parse_multipart_boundary(at, length, offset, &boundary_str, &boundary_len)) {
                return -1;
            }
            impl->mt_parser = multipart_parser_init(boundary_str, boundary_len, &mt_parser_settings);
            if (!impl->mt_parser) {
                return -1;
            }
            impl->form_data_buffer = new String(SW_BUFFER_SIZE_STD);
            impl->mt_parser->data = ctx;
            swoole_trace_log(SW_TRACE_HTTP, "form_data, boundary_str=%s", boundary_str);
        }
    }
    return 0;
}

static int http_request_on_headers_complete(llhttp_t *parser) {
    auto *ctx = static_cast<Context *>(parser->data);
    ctx->version = parser->http_major * 100 + parser->http_minor;
    ctx->server_protocol = std::string(ctx->version == 101 ? "HTTP/1.1" : "HTTP/1.0");
    ctx->keepalive = llhttp_should_keep_alive(parser);
    return 0;
}

static int http_request_on_body(llhttp_t *parser, const char *at, size_t length) {
    if (length == 0) {
        return 0;
    }

    auto *ctx = static_cast<Context *>(parser->data);
    auto *impl = ctx->impl;

    if (impl->mt_parser != nullptr) {
        multipart_parser *multipart_parser = impl->mt_parser;
        if (impl->is_beginning) {
            /* Compatibility: some clients may send extra EOL */
            do {
                if (*at != '\r' && *at != '\n') {
                    break;
                }
                at++;
                length--;
            } while (length != 0);
            impl->is_beginning = false;
        }
        if (impl->upload_preprocessed && !impl->upload_files_collected) {
            bool valid = collect_upload_tmpfiles(multipart_parser, at, length, &impl->upload_tmpfile_paths);
            impl->upload_files_collected = true;
            if (!valid) {
                return SW_ERR;
            }
        }
        ssize_t n = multipart_parser_execute(multipart_parser, at, length);
        if (sw_unlikely(n < 0)) {
            int l_error = multipart_parser_error_msg(multipart_parser, sw_tg_buffer()->str, sw_tg_buffer()->size);
            swoole_error_log(SW_LOG_WARNING,
                             SW_ERROR_SERVER_INVALID_REQUEST,
                             "parse multipart body failed, reason: %.*s",
                             l_error,
                             sw_tg_buffer()->str);
            return -1;
        } else if (sw_unlikely((size_t) n != length)) {
            swoole_error_log(SW_LOG_WARNING,
                             SW_ERROR_SERVER_INVALID_REQUEST,
                             "parse multipart body failed, %zd/%zu bytes processed",
                             n,
                             length);
            return -1;
        }
    } else {
        ctx->body.append(at, length);
    }

    return impl->completed ? HPE_PAUSED : 0;
}

static int multipart_body_on_header_field(multipart_parser *p, const char *at, size_t length) {
    auto *ctx = static_cast<Context *>(p->data);
    auto &header = ctx->impl->part_header;
    return header.append(header.name, at, length) ? SW_OK : SW_ERR;
}

static int multipart_body_on_header_value(multipart_parser *p, const char *at, size_t length) {
    auto *ctx = static_cast<Context *>(p->data);
    auto &header = ctx->impl->part_header;
    return header.append(header.value, at, length) ? SW_OK : SW_ERR;
}

static int multipart_body_process_header(multipart_parser *p) {
    auto *ctx = static_cast<Context *>(p->data);
    ContextImpl *impl = ctx->impl;
    const auto &header_name = impl->part_header.name;
    const auto &header_value = impl->part_header.value;
    const char *header_name_ptr = header_name.c_str();
    size_t header_len = header_name.length();
    const char *at = header_value.c_str();
    size_t length = header_value.length();

    if (SW_STRCASEEQ(header_name_ptr, header_len, "content-disposition")) {
        if (impl->disposition_seen) {
            swoole_warning("duplicate multipart Content-Disposition");
            return SW_ERR;
        }
        impl->disposition_seen = true;
        std::unordered_map<std::string, std::string> info;
        ParseCookieCallback cb = [&info](char *key, size_t key_len, char *value, size_t value_len) {
            info[std::string(key, key_len)] = std::string(value, value_len);
            return true;
        };
        if (!parse_cookie(at, length, cb)) {
            swoole_error_log(
                SW_LOG_WARNING, SW_ERROR_SERVER_INVALID_REQUEST, "multipart Content-Disposition is too large");
            return SW_ERR;
        }
        auto name = info.find("name");
        if (name == info.end()) {
            return 0;
        }
        impl->current_form_data_name = name->second;
        auto filename = info.find("filename");
        if (filename == info.end()) {
            impl->current_part_is_file = false;
        } else {
            impl->current_part_is_file = true;
        }
    } else if (SW_STRCASEEQ(header_name_ptr, header_len, SW_HTTP_UPLOAD_FILE) && impl->upload_preprocessed) {
        /**
         * Preprocessed upload bodies replace file content with a temporary file path. The original Content-Length
         * remains, so mark the request completed after consuming the generated marker.
         */
        std::string tmp_file(at, length);
        // ContextImpl owns every generated path, including rejected and duplicate markers.
        if (!impl->current_part_is_file || impl->current_form_data_name.empty()) {
            swoole_warning("upload file marker has no matching multipart file metadata");
            return 0;
        }
        if (ctx->files.find(impl->current_form_data_name) != ctx->files.end()) {
            return 0;
        }
        impl->completed = true;
        ctx->files[impl->current_form_data_name] = tmp_file;
    }

    return 0;
}

static int multipart_body_on_header_value_complete(multipart_parser *p) {
    int result = multipart_body_process_header(p);
    static_cast<Context *>(p->data)->impl->part_header.clear();
    return result;
}

static int multipart_body_on_data(multipart_parser *p, const char *at, size_t length) {
    auto *ctx = static_cast<Context *>(p->data);
    auto *impl = ctx->impl;

    if (impl->current_part_is_file) {
        if (p->fp == nullptr) {
            return 0;
        }
        ssize_t n = fwrite(at, sizeof(char), length, p->fp);
        if (n != (off_t) length) {
            fclose(p->fp);
            p->fp = nullptr;
            swoole_sys_warning("write upload file failed");
            return SW_ERR;
        }
        return 0;
    }

    if (!impl->current_form_data_name.empty()) {
        impl->form_data_buffer->append(at, length);
    }
    return 0;
}

static int multipart_body_on_header_complete(multipart_parser *p) {
    auto *ctx = static_cast<Context *>(p->data);
    const auto *impl = ctx->impl;
    if (impl->current_form_data_name.empty() || !impl->current_part_is_file) {
        return 0;
    }

    if (ctx->files.find(impl->current_form_data_name) != ctx->files.end()) {
        return 0;
    }

    char file_path[SW_HTTP_UPLOAD_TMPDIR_SIZE] = "/tmp/swoole.upfile.XXXXXX";
    int tmpfile = swoole_tmpfile(file_path);
    if (tmpfile < 0) {
        return SW_ERR;
    }

    FILE *fp = fdopen(tmpfile, "wb+");
    if (fp == nullptr) {
        swoole_sys_warning("fopen(%s) failed", file_path);
        ::close(tmpfile);
        unlink(file_path);
        return SW_ERR;
    }
    p->fp = fp;
    ctx->files[impl->current_form_data_name] = file_path;

    return 0;
}

static int multipart_body_on_data_end(multipart_parser *p) {
    auto *ctx = static_cast<Context *>(p->data);
    ContextImpl *impl = ctx->impl;

    if (!impl->current_form_data_name.empty() && !impl->current_part_is_file) {
        ctx->form_data[impl->current_form_data_name] = impl->form_data_buffer->to_std_string();
        impl->form_data_buffer->clear();
    }

    if (p->fp != nullptr && !close_upload_file(p->fp)) {
        return SW_ERR;
    }

    impl->part_header.clear();
    impl->disposition_seen = false;
    impl->current_part_is_file = false;
    impl->current_form_data_name.clear();

    return 0;
}

static int http_request_message_complete(llhttp_t *p) {
    const auto *ctx = static_cast<Context *>(p->data);
    auto *impl = ctx->impl;

    // An empty multipart body is accepted, matching the extension parser.
    if (impl->mt_parser && !impl->is_beginning && !multipart_parser_is_complete(impl->mt_parser)) {
        return -1;
    }
    impl->completed = true;
    return HPE_PAUSED;
}

bool Context::end(const char *data, size_t length) {
    const bool head = impl && impl->parser.method == HTTP_HEAD;
    const bool allow_length = response.code >= 200 && response.code != SW_HTTP_NO_CONTENT &&
                              !(impl && impl->parser.method == HTTP_CONNECT && response.code < 300);
    const bool has_content = allow_length && response.code != SW_HTTP_NOT_MODIFIED;
    // An empty response still needs a boundary. HEAD and 304 may describe a different representation length.
    bool add_length = has_content && (!head || length > 0);
    const bool send_body = has_content && !head && length > 0;

    char buf[1024];
    sw_tg_buffer()->clear();
    sw_tg_buffer()->append(SW_STRL("HTTP/1.1 "));
    sw_tg_buffer()->append(get_status_message(response.code));
    sw_tg_buffer()->append(SW_STRL("\r\n"));
    for (const auto &iter : response.headers) {
        if (SW_STRCASEEQ(iter.first.data(), iter.first.size(), "Content-Length")) {
            if (!allow_length || send_body) {
                continue;
            }
            add_length = false;
        } else if (SW_STRCASEEQ(iter.first.data(), iter.first.size(), "Transfer-Encoding")) {
            add_length = false;
        }
        size_t n = sw_snprintf(buf, sizeof(buf), "%s: %s\r\n", iter.first.c_str(), iter.second.c_str());
        sw_tg_buffer()->append(buf, n);
    }
    if (add_length) {
        sw_tg_buffer()->append_format("Content-Length: %zu\r\n", length);
    }
    sw_tg_buffer()->append(SW_STRL("\r\n"));
    if (!server_->send(session_id_, sw_tg_buffer()->str, sw_tg_buffer()->length)) {
        swoole_warning("failed to send HTTP header");
        return false;
    }
    if (send_body && !server_->send(session_id_, data, length)) {
        swoole_warning("failed to send HTTP body");
        return false;
    }
    if (!keepalive) {
        server_->close(session_id_, false);
    }
    return true;
}

Context::~Context() {
    // Preprocessed paths are owned by ContextImpl, including paths rejected by metadata validation.
    if (impl && impl->upload_preprocessed) {
        return;
    }
    for (auto &kv : files) {
        if (file_exists(kv.second)) {
            unlink(kv.second.c_str());
        }
    }
}

static std::function<void(Context &ctx)> http_server_on_request;

std::shared_ptr<Server> listen(const std::string &addr, const std::function<void(Context &ctx)> &cb, int mode) {
    auto server = std::make_shared<Server>(static_cast<Server::Mode>(mode));
    auto index = addr.find(':');
    if (index == std::string::npos) {
        swoole_warning("incorrect server listening address");
        return nullptr;
    }

    std::string host = addr.substr(0, index);
    if (host.empty()) {
        host = "0.0.0.0";
    }

    int port = sw_atoi(addr.substr(index + 1).c_str());
    auto port_object = server->add_port(SW_SOCK_TCP, host.c_str(), port);
    if (!port_object) {
        return nullptr;
    }

    http_server_on_request = cb;

    server->onReceive = [](Server *server, RecvData *req) {
        SessionId session_id = req->info.fd;
        Connection *conn = server->get_connection_verify_no_ssl(session_id);
        if (!conn) {
            swoole_error_log(SW_LOG_TRACE, SW_ERROR_SESSION_NOT_EXIST, "session[%ld] is closed", session_id);
            return SW_OK;
        }
        ContextImpl impl;
        impl.upload_preprocessed = (req->info.ext_flags & SW_HTTP_EXT_FLAG_UPLOAD_PREPROCESSED) != 0;
        Context ctx(server, session_id, &impl);
        if (impl.parse(ctx, req->data, req->info.len)) {
            http_server_on_request(ctx);
        } else {
            impl.destroy_multipart_parser();
            server->send(session_id, SW_STRL(SW_HTTP_BAD_REQUEST_PACKET));
            server->close(session_id, false);
        }
        return SW_OK;
    };

    port_object->open_http_protocol = true;

    if (server->create() == SW_ERR) {
        return nullptr;
    }

    return server;
}
}  // namespace http_server
}  // namespace swoole
