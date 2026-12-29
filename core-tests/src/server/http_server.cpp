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
  | @link     https://www.swoole.com/                                    |
  | @contact  team@swoole.com                                            |
  | @license  https://github.com/swoole/swoole-src/blob/master/LICENSE   |
  | @Author   Tianfeng Han  <rango@swoole.com>                           |
  +----------------------------------------------------------------------+
*/

#include "test_core.h"

#include "httplib_client.h"
#include "llhttp.h"
#include "multipart_parser.h"
#include "swoole_server.h"
#include "swoole_file.h"
#include "swoole_http.h"
#include "swoole_http2.h"
#include "swoole_util.h"

#include <openssl/sha.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/buffer.h>

using namespace swoole;
using namespace std;
using http_server::Context;
using network::Client;
using network::SyncClient;
using swoole::http_server::parse_multipart_boundary;

struct http_context {
    unordered_map<string, string> headers;
    unordered_map<string, string> response_headers;
    string url;
    string current_key;
    Server *server;
    int fd;
    bool completed;

    void setHeader(string key, string value) {
        response_headers[key] = value;
    }

    void response(enum swHttpStatusCode code, string body) {
        response_headers["Content-Length"] = to_string(body.length());
        response(code);
        server->send(fd, body.c_str(), body.length());
    }

    void response(int code) {
        String *buf = make_string(1024);
        buf->length = sw_snprintf(buf->str, buf->size, "HTTP/1.1 %s\r\n", http_server::get_status_message(code));
        for (auto &kv : response_headers) {
            buf->append(kv.first.c_str(), kv.first.length());
            buf->append(SW_STRL(": "));
            buf->append(kv.second.c_str(), kv.second.length());
            buf->append(SW_STRL("\r\n"));
        }
        buf->append(SW_STRL("\r\n"));
        server->send(fd, buf->str, buf->length);
        delete buf;
    }

    void dump_headers() {
        for (auto kv : headers) {
            std::cout << kv.first << ": " << kv.second << "\n";
        }
    }

    static std::string base64Encode(const unsigned char *input, int length) {
        BIO *bmem = nullptr;
        BIO *b64 = nullptr;
        BUF_MEM *bptr = nullptr;

        b64 = BIO_new(BIO_f_base64());
        BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
        bmem = BIO_new(BIO_s_mem());
        b64 = BIO_push(b64, bmem);

        BIO_write(b64, input, length);
        BIO_flush(b64);
        BIO_get_mem_ptr(b64, &bptr);

        std::string encoded(bptr->data, bptr->length);
        BIO_free_all(b64);

        return encoded;
    }

    std::string createWebSocketAccept() {
        std::string keyWithMagic = headers["Sec-WebSocket-Key"] + SW_WEBSOCKET_GUID;

        unsigned char sha1Result[SHA_DIGEST_LENGTH];
        SHA1(reinterpret_cast<const unsigned char *>(keyWithMagic.c_str()), keyWithMagic.length(), sha1Result);

        return base64Encode(sha1Result, SHA_DIGEST_LENGTH);
    }
};

static int handle_on_message_complete(llhttp_t *parser) {
    http_context *ctx = reinterpret_cast<http_context *>(parser->data);
    ctx->completed = true;
    return 0;
}

static int handle_on_header_field(llhttp_t *parser, const char *at, size_t length) {
    http_context *ctx = reinterpret_cast<http_context *>(parser->data);
    ctx->current_key = string(at, length);
    return 0;
}

static int handle_on_header_value(llhttp_t *parser, const char *at, size_t length) {
    http_context *ctx = reinterpret_cast<http_context *>(parser->data);
    ctx->headers[ctx->current_key] = string(at, length);
    return 0;
}

static int handle_on_url(llhttp_t *parser, const char *at, size_t length) {
    http_context *ctx = reinterpret_cast<http_context *>(parser->data);
    ctx->url = std::string(at, length);
    return 0;
}

static void test_base_server(function<void(Server *)> fn) {
    thread child_thread;
    Server serv(Server::MODE_BASE);
    serv.worker_num = 1;
    serv.enable_reuse_port = true;
    serv.heartbeat_check_interval = 1;
    serv.private_data_2 = (void *) &fn;

    test::counter_init();

    serv.static_handler.enabled = true;
    ASSERT_TRUE(serv.static_handler.set_document_root(test::get_root_path()));

    serv.static_handler.add_location("/examples");
    serv.add_http_compression_type("text/html");

    sw_logger()->set_level(SW_LOG_WARNING);

    ListenPort *port = serv.add_port(SW_SOCK_TCP, TEST_HOST, 0);
    if (!port) {
        swoole_warning("listen failed, [error=%d]", swoole_get_last_error());
        exit(2);
    }
    port->open_http_protocol = true;
    port->open_websocket_protocol = true;

    serv.create();

    serv.onWorkerStart = [&child_thread](Server *serv, Worker *worker) {
        function<void(Server *)> fn = *(function<void(Server *)> *) serv->private_data_2;
        child_thread = thread(fn, serv);
    };

    serv.onClose = [](Server *serv, DataHead *info) -> void {
        auto session_id = info->fd;
        auto conn = serv->get_connection_by_session_id(session_id);
        if (conn->close_actively) {
            EXPECT_EQ(info->reactor_id, -1);
        } else {
            EXPECT_GE(info->reactor_id, 0);
        }
    };

    serv.onReceive = [](Server *serv, RecvData *req) -> int {
        auto session_id = req->info.fd;
        auto conn = serv->get_connection_by_session_id(session_id);

        test::counter_incr(0);

        if (conn->is_websocket_active()) {
            sw_tg_buffer()->clear();
            uchar flags = 0;
            uchar opcode = 0;
            websocket::parse_ext_flags(req->info.ext_flags, &opcode, &flags);

            if (opcode == websocket::OPCODE_PING) {
                websocket::encode(
                    sw_tg_buffer(), req->data, req->info.len, websocket::OPCODE_PONG, websocket::FLAG_FIN);
                serv->send(session_id, sw_tg_buffer()->str, sw_tg_buffer()->length);
            } else if (opcode == websocket::OPCODE_CLOSE) {
                // pass
            } else {
                std::string resp = "Swoole: " + string(req->data, req->info.len);
                websocket::encode(
                    sw_tg_buffer(), resp.c_str(), resp.length(), websocket::OPCODE_TEXT, websocket::FLAG_FIN);
                serv->send(session_id, sw_tg_buffer()->str, sw_tg_buffer()->length);
            }

            return SW_OK;
        }

        llhttp_t parser = {};
        llhttp_settings_t settings = {};
        llhttp_init(&parser, HTTP_REQUEST, &settings);

        http_context ctx = {};
        parser.data = &ctx;
        ctx.server = serv;
        ctx.fd = session_id;

        settings.on_url = handle_on_url;
        settings.on_header_field = handle_on_header_field;
        settings.on_header_value = handle_on_header_value;
        settings.on_message_complete = handle_on_message_complete;

        enum llhttp_errno err = llhttp_execute(&parser, req->data, req->info.len);

        if (err == HPE_PAUSED_UPGRADE) {
            ctx.setHeader("Connection", "Upgrade");
            ctx.setHeader("Sec-WebSocket-Accept", ctx.createWebSocketAccept());
            ctx.setHeader("Sec-WebSocket-Version", "13");
            ctx.setHeader("Upgrade", "websocket");
            ctx.setHeader("Content-Length", "0");

            ctx.response(SW_HTTP_SWITCHING_PROTOCOLS);

            conn->websocket_status = websocket::STATUS_ACTIVE;

            if (ctx.url == "/ws/close") {
                swoole_timer_after(200, [serv, session_id](Timer *, TimerNode *) {
                    sw_tg_buffer()->clear();
                    websocket::pack_close_frame(
                        sw_tg_buffer(), websocket::CLOSE_POLICY_ERROR, SW_STRL("swoole close"), 0);
                    serv->send(session_id, sw_tg_buffer()->str, sw_tg_buffer()->length);
                });
            }

            return SW_OK;
        }

        if (err != HPE_OK) {
            fprintf(stderr, "Parse error: %s %s\n", llhttp_errno_name(err), parser.reason);
            return SW_ERR;
        }
        EXPECT_EQ(err, HPE_OK);

        if (ctx.url == "/just/get/file") {
            std::string filename = test::get_root_path() + "/examples/test.jpg";
            serv->sendfile(session_id, filename.c_str(), filename.length(), 0, 0);
        } else {
            ctx.response(SW_HTTP_OK, "hello world");
        }

        EXPECT_EQ(ctx.headers["User-Agent"], httplib::USER_AGENT);

        return SW_OK;
    };

    serv.start();
    child_thread.join();
}

static Server *test_http_server(Server::DispatchMode dispatch_mode = Server::DISPATCH_FDMOD,
                                bool ssl = false,
                                int worker_num = 2,
                                Server::Mode mode = Server::MODE_PROCESS) {
    auto server = new Server(mode);
    server->user_ = std::string("root");
    server->group_ = std::string("root");
    server->chroot_ = std::string("/");
    server->worker_num = worker_num;
    server->dispatch_mode = dispatch_mode;
    server->open_cpu_affinity = true;
    sw_logger()->set_level(SW_LOG_WARNING);

    ListenPort *port = ssl ? server->add_port((enum swSocketType)(SW_SOCK_TCP | SW_SOCK_SSL), TEST_HOST, 0)
                           : server->add_port(SW_SOCK_TCP, TEST_HOST, 0);

    port->open_http_protocol = true;
    port->open_websocket_protocol = true;
    port->open_tcp_keepalive = true;
    port->tcp_fastopen = true;
    port->tcp_defer_accept = true;

    server->static_handler.enabled = true;
    server->static_handler.set_document_root(test::get_root_path());
    server->static_handler.add_location("/examples");

    server->create();

    server->onStart = [](Server *serv) {
        // printf("onStart\n");
    };

    server->onClose = [](Server *serv, DataHead *info) -> void {
        auto session_id = info->fd;
        auto conn = serv->get_connection_by_session_id(session_id);
        if (conn->close_actively) {
            ASSERT_EQ(info->reactor_id, -1);
        } else {
            ASSERT_GE(info->reactor_id, 0);
        }
        // printf("onClose\n");
    };

    server->onConnect = [](Server *serv, DataHead *info) -> void {
        // printf("onConnect\n");
    };

    server->onReceive = [&](Server *serv, RecvData *req) -> int {
        auto session_id = req->info.fd;
        auto conn = serv->get_connection_by_session_id(session_id);

        EXPECT_LE(serv->get_idle_worker_num(), serv->worker_num);
        EXPECT_TRUE(serv->is_healthy_connection(microtime(), conn));

        llhttp_t parser = {};
        llhttp_settings_t settings = {};
        llhttp_init(&parser, HTTP_REQUEST, &settings);

        http_context ctx = {};
        parser.data = &ctx;
        ctx.server = serv;
        ctx.fd = session_id;

        settings.on_url = handle_on_url;
        settings.on_header_field = handle_on_header_field;
        settings.on_header_value = handle_on_header_value;
        settings.on_message_complete = handle_on_message_complete;

        llhttp_errno err = llhttp_execute(&parser, req->data, req->info.len);
        if (err != HPE_OK) {
            fprintf(stderr, "Parse error: %s %s\n", llhttp_errno_name(err), parser.reason);
            return SW_ERR;
        }

        if (ctx.url == "/overflow") {
            conn->overflow = 1;
        }

        if (ctx.url == "/pause") {
            serv->feedback(session_id, SW_SERVER_EVENT_PAUSE_RECV);
        }

        EXPECT_EQ(err, HPE_OK);
        ctx.response(SW_HTTP_OK, "hello world");

        return SW_OK;
    };

    return server;
}

static Server *test_proxy_server() {
    Server *server = new Server(Server::MODE_BASE);
    server->worker_num = 1;

    ListenPort *port = server->add_port(SW_SOCK_TCP, TEST_HOST, 0);
    port->kernel_socket_send_buffer_size = INT_MAX;
    port->kernel_socket_recv_buffer_size = INT_MAX;
    port->open_tcp_nodelay = true;
    if (!port) {
        swoole_warning("listen failed, [error=%d]", swoole_get_last_error());
        exit(2);
    }

    server->static_handler.enabled = true;
    server->static_handler.set_document_root(test::get_root_path());
    server->static_handler.add_location("/examples");

    server->get_primary_port()->set_package_max_length(64 * 1024);
    port->open_http_protocol = 1;
    port->open_websocket_protocol = 1;

    server->create();

    server->onReceive = [&](Server *server, RecvData *req) -> int {
        auto session_id = req->info.fd;

        swoole_set_worker_id(server->worker_num);

        llhttp_t parser = {};
        llhttp_settings_t settings = {};
        llhttp_init(&parser, HTTP_REQUEST, &settings);

        http_context ctx = {};
        parser.data = &ctx;
        ctx.server = server;
        ctx.fd = session_id;

        settings.on_url = handle_on_url;
        settings.on_header_field = handle_on_header_field;
        settings.on_header_value = handle_on_header_value;
        settings.on_message_complete = handle_on_message_complete;

        enum llhttp_errno err = llhttp_execute(&parser, req->data, req->info.len);

        if (err != HPE_OK) {
            fprintf(stderr, "Parse error: %s %s\n", llhttp_errno_name(err), parser.reason);
            return SW_ERR;
        }

        if (ctx.url == "/just/get/file") {
            std::string filename = test::get_root_path() + "/examples/test.jpg";
            server->sendfile(session_id, filename.c_str(), filename.length(), 0, 0);
        } else {
            ctx.response(SW_HTTP_OK, "hello world");
        }

        EXPECT_EQ(err, HPE_OK);
        EXPECT_EQ(ctx.headers["User-Agent"], httplib::USER_AGENT);
        return SW_OK;
    };

    return server;
}

TEST(http_server, get) {
    test_base_server([](Server *serv) {
        swoole_signal_block_all();

        auto port = serv->get_primary_port();

        httplib::Client cli(TEST_HOST, port->port);
        auto resp = cli.Get("/index.html");
        EXPECT_EQ(resp->status, 200);
        EXPECT_EQ(resp->body, string("hello world"));

        kill(getpid(), SIGTERM);
    });
}

TEST(http_server, reset_connection) {
    test_base_server([](Server *serv) {
        swoole_signal_block_all();

        const auto port = serv->get_primary_port();
        Client c(SW_SOCK_TCP, false);
        EXPECT_EQ(c.connect(TEST_HOST, port->port), 0);
        c.send(SW_STRL("GET /index.html HTTP/1.1"));
        usleep(10000);
        c.close();

        kill(getpid(), SIGTERM);
    });

    ASSERT_EQ(test::counter_get(0), 0);
}

TEST(http_server, heartbeat_check_interval) {
    test_base_server([](Server *serv) {
        swoole_signal_block_all();

        auto port = serv->get_primary_port();

        httplib::Client cli(TEST_HOST, port->port);
        cli.set_keep_alive(true);
        auto resp = cli.Get("/index.html");
        EXPECT_EQ(resp->status, 200);
        EXPECT_EQ(resp->body, string("hello world"));
        sleep(3);

        kill(getpid(), SIGTERM);
    });
}

TEST(http_server, idle_time) {
    test_base_server([](Server *serv) {
        swoole_signal_block_all();
        auto port = serv->get_primary_port();
        port->max_idle_time = 1;

        httplib::Client cli(TEST_HOST, port->port);
        cli.set_keep_alive(true);
        auto resp = cli.Get("/index.html");
        EXPECT_EQ(resp->status, 200);

        sleep(2);
        kill(getpid(), SIGTERM);
    });
}

TEST(http_server, post) {
    test_base_server([](Server *serv) {
        swoole_signal_block_all();

        auto port = serv->get_primary_port();

        httplib::Client cli(TEST_HOST, port->port);
        httplib::Params params;
        params.emplace("name", "john");
        params.emplace("note", "coder");
        auto resp = cli.Post("/index.html", params);
        EXPECT_EQ(resp->status, 200);
        EXPECT_EQ(resp->body, string("hello world"));

        kill(getpid(), SIGTERM);
    });
}

TEST(http_server, static_get) {
    test_base_server([](Server *serv) {
        swoole_signal_block_all();

        auto port = serv->get_primary_port();

        httplib::Client cli(TEST_HOST, port->port);
        auto resp = cli.Get("/examples/test.jpg");
        EXPECT_EQ(resp->status, 200);

        string file = test::get_root_path() + "/examples/test.jpg";
        File fp(file, O_RDONLY);
        EXPECT_TRUE(fp.ready());

        auto str = fp.read_content();

        EXPECT_EQ(resp->body, str->to_std_string());

        resp = cli.Get("/just/get/file");
        EXPECT_EQ(resp, nullptr);
        kill(getpid(), SIGTERM);
    });
}

TEST(http_server, static_files) {
    File index_file(test::get_root_path() + "/README.md", O_RDONLY);
    ASSERT_TRUE(index_file.ready());
    auto index_content = index_file.read_content();
    ASSERT_NE(index_content, nullptr);
    const auto expected_index = index_content->to_std_string();

    test_base_server([expected_index](Server *serv) {
        serv->static_handler.autoindex = true;
        serv->static_handler.add_location("");

        swoole_signal_block_all();
        auto port = serv->get_primary_port();
        httplib::Client cli(TEST_HOST, port->port);

        auto resp = cli.Get("/");
        EXPECT_EQ(resp->status, 200);
        std::string::size_type postion = resp->body.find("Index of");
        EXPECT_TRUE(postion != std::string::npos);

        // directory not exists
        resp = cli.Get("/test/../");
        EXPECT_EQ(resp->status, 404);

        // must be document_root
        resp = cli.Get("//tests/../");
        EXPECT_EQ(resp->status, 404);

        resp = cli.Get("/tests/../README.md");
        EXPECT_EQ(resp->status, 200);

        // file not exists
        resp = cli.Get("/not-exists.jpg");
        EXPECT_EQ(resp->status, 404);

        // try again
        serv->static_handler.add_index_file("README.md");
        resp = cli.Get("/");
        EXPECT_EQ(resp->status, 200);
        EXPECT_EQ(resp->body, expected_index);

        kill(getpid(), SIGTERM);
    });
}

TEST(http_server, static_files_autoindex_escape) {
    test_base_server([](Server *serv) {
        char dir_template[] = "/tmp/swoole-autoindex-XXXXXX";
        char *document_root = mkdtemp(dir_template);
        ASSERT_NE(document_root, nullptr);

        std::string filename = "evil\"><img src=x onerror=alert(1)>&.txt";
        std::string filepath = std::string(document_root) + "/" + filename;
        FILE *fp = fopen(filepath.c_str(), "w");
        ASSERT_NE(fp, nullptr);
        ASSERT_GT(fputs("ok", fp), 0);
        ASSERT_EQ(fclose(fp), 0);

        serv->static_handler.autoindex = true;
        serv->static_handler.add_location("");
        ASSERT_TRUE(serv->static_handler.set_document_root(document_root));

        swoole_signal_block_all();
        auto port = serv->get_primary_port();
        httplib::Client cli(TEST_HOST, port->port);

        auto resp = cli.Get("/");
        ASSERT_TRUE(resp != nullptr);
        EXPECT_EQ(resp->status, 200);
        EXPECT_EQ(resp->body.find("<img src=x onerror=alert(1)>"), std::string::npos);
        EXPECT_NE(resp->body.find("evil&quot;&gt;&lt;img src=x onerror=alert(1)&gt;&amp;.txt"), std::string::npos);
        EXPECT_NE(resp->body.find("href=\"/evil%22%3E%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E%26.txt\""),
                  std::string::npos);

        unlink(filepath.c_str());
        rmdir(document_root);
        kill(getpid(), SIGTERM);
    });
}

static void request_with_header(const char *date_format, time_t modified_time, httplib::Client *cli) {
    SCOPED_TRACE(date_format);
    tm time_info = {};
    ASSERT_NE(gmtime_r(&modified_time, &time_info), nullptr);
    char temp[128];
    ASSERT_GT(strftime(temp, sizeof(temp), date_format, &time_info), 0u);
    httplib::Headers headers = {{"If-Modified-Since", temp}};
    auto resp = cli->Get("/", headers);
    ASSERT_NE(resp, nullptr);
    EXPECT_EQ(resp->status, SW_HTTP_NOT_MODIFIED);
    EXPECT_TRUE(resp->body.empty());
}

TEST(http_server, not_modify) {
    File index_file(test::get_root_path() + "/README.md", O_RDONLY);
    ASSERT_TRUE(index_file.ready());
    FileStatus index_stat = {};
    ASSERT_TRUE(index_file.stat(&index_stat));
    auto index_content = index_file.read_content();
    ASSERT_NE(index_content, nullptr);
    const auto modified_time = index_stat.st_mtime;
    const auto expected_index = index_content->to_std_string();

    test_base_server([modified_time, expected_index](Server *serv) {
        ON_SCOPE_EXIT {
            kill(getpid(), SIGTERM);
        };
        serv->static_handler.autoindex = true;
        serv->static_handler.add_location("");

        swoole_signal_block_all();
        auto port = serv->get_primary_port();
        httplib::Client cli(TEST_HOST, port->port);

        serv->static_handler.add_index_file("README.md");
        auto resp = cli.Get("/");
        ASSERT_NE(resp, nullptr);
        EXPECT_EQ(resp->status, SW_HTTP_OK);
        EXPECT_EQ(resp->body, expected_index);

        // An unchanged index file produces a complete, bodyless 304 response.
        request_with_header(SW_HTTP_RFC1123_DATE_GMT, modified_time, &cli);
        request_with_header(SW_HTTP_RFC1123_DATE_UTC, modified_time, &cli);
        request_with_header(SW_HTTP_RFC850_DATE, modified_time, &cli);
        request_with_header(SW_HTTP_ASCTIME_DATE, modified_time, &cli);
    });
}

TEST(http_server, proxy_file) {
    Server *server = test_proxy_server();
    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };

        sleep(1);
        auto port = server->get_primary_port();
        httplib::Client cli(TEST_HOST, port->port);

        auto resp = cli.Get("/just/get/file");
        ASSERT_EQ(resp, nullptr);
    }
}

// need fix
TEST(http_server, proxy_response) {
    Server *server = test_proxy_server();
    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };
        sleep(1);
        auto port = server->get_primary_port();
        httplib::Client cli(TEST_HOST, port->port);
        auto resp = cli.Get("/");
        ASSERT_EQ(resp, nullptr);
        //        ASSERT_EQ(resp->body, string("hello world"));
    }
}

static void websocket_test(int server_port, const char *data, size_t length, bool mask = false) {
    httplib::Client cli(TEST_HOST, server_port);

    if (mask) {
        cli.set_websocket_mask(true);
    }

    httplib::Headers headers;
    EXPECT_TRUE(cli.Upgrade("/websocket", headers));
    EXPECT_TRUE(cli.Push(data, length));

    auto msg = cli.Recv();
    ASSERT_NE(msg.get(), nullptr);
    EXPECT_EQ(string(msg->payload, msg->payload_length), string("Swoole: ") + string(data, length));
}

TEST(http_server, websocket_small) {
    test_base_server([](Server *serv) {
        swoole_signal_block_all();
        websocket_test(serv->get_primary_port()->get_port(), SW_STRL("hello world, swoole is best!"));
        kill(getpid(), SIGTERM);
    });
}

TEST(http_server, websocket_medium) {
    test_base_server([](Server *serv) {
        swoole_signal_block_all();

        String str(8192);
        str.repeat("A", 1, 8192);
        websocket_test(serv->get_primary_port()->get_port(), str.value(), str.get_length());

        kill(getpid(), SIGTERM);
    });
}

TEST(http_server, websocket_big) {
    test_base_server([](Server *serv) {
        swoole_signal_block_all();

        String str(128 * 1024);
        str.repeat("A", 1, str.capacity() - 1);
        websocket_test(serv->get_primary_port()->get_port(), str.value(), str.get_length());

        kill(getpid(), SIGTERM);
    });
}

TEST(http_server, websocket_mask) {
    test_base_server([](Server *serv) {
        swoole_signal_block_all();

        String str(64 * 128);
        str.append_random_bytes(str.capacity(), true);

        websocket_test(serv->get_primary_port()->get_port(), str.value(), str.get_length(), true);

        kill(getpid(), SIGTERM);
    });
}

static auto packet = "hello world\n";

TEST(http_server, websocket_encode) {
    auto buffer = sw_tg_buffer();
    buffer->clear();

    auto log_file = TEST_LOG_FILE;

    ASSERT_TRUE(websocket::encode(
        buffer, packet, strlen(packet), websocket::OPCODE_TEXT, websocket::FLAG_FIN | websocket::FLAG_MASK));
    websocket::Frame ws;

    ASSERT_TRUE(websocket::decode(&ws, buffer->str, buffer->length));

    FILE *fp = fopen(log_file, "a+");
    ASSERT_NE(fp, nullptr);
    auto ori_fp = swoole_get_stdout_stream();
    swoole_set_stdout_stream(fp);
    websocket::print_frame(&ws);
    fclose(fp);
    swoole_set_stdout_stream(ori_fp);

    File f(log_file, File::READ);
    auto rs = f.read_content();

    ASSERT_TRUE(rs->contains("FIN: 1,"));
    ASSERT_TRUE(rs->contains("RSV1: 0,"));
    ASSERT_TRUE(rs->contains("opcode: 1,"));
    ASSERT_TRUE(rs->contains("payload: hello world\n"));

    f.close();

    unlink(log_file);
}

TEST(http_server, websocket_compressed_control_frame) {
    auto buffer = sw_tg_buffer();
    websocket::Frame frame;
    const uint8_t control_opcodes[] = {
        websocket::OPCODE_CLOSE,
        websocket::OPCODE_PING,
        websocket::OPCODE_PONG,
    };

    for (auto opcode : control_opcodes) {
        buffer->clear();
        ASSERT_TRUE(websocket::encode(buffer, "", 0, opcode, websocket::FLAG_FIN | websocket::FLAG_RSV1));
        ASSERT_FALSE(websocket::decode(&frame, buffer->str, buffer->length));
    }

    // a compressed data frame must still be accepted
    buffer->clear();
    ASSERT_TRUE(websocket::encode(buffer, "", 0, websocket::OPCODE_TEXT, websocket::FLAG_FIN | websocket::FLAG_RSV1));
    ASSERT_TRUE(websocket::decode(&frame, buffer->str, buffer->length));
}

TEST(http_server, node_websocket_client_1) {
    unlink(TEST_LOG_FILE);

    test_base_server([](Server *serv) {
        swoole_signal_block_all();

        EXPECT_EQ(test::exec_js_script("ws_1.js", std::to_string(serv->get_primary_port()->get_port())), 0);

        kill(serv->get_master_pid(), SIGTERM);
    });

    File fp(TEST_LOG_FILE, O_RDONLY);
    EXPECT_TRUE(fp.ready());
    auto str = fp.read_content();
    ASSERT_TRUE(str->contains("received: Swoole: hello world"));
    ASSERT_TRUE(str->contains("the node websocket client is closed"));

    fp.close();
    unlink(TEST_LOG_FILE);
}

TEST(http_server, node_websocket_client_2) {
    unlink(TEST_LOG_FILE);

    test_base_server([](Server *serv) {
        swoole_signal_block_all();

        EXPECT_EQ(test::exec_js_script("ws_2.js", std::to_string(serv->get_primary_port()->get_port())), 0);

        kill(serv->get_master_pid(), SIGTERM);
    });

    File fp(TEST_LOG_FILE, O_RDONLY);
    EXPECT_TRUE(fp.ready());
    auto str = fp.read_content();
    ASSERT_TRUE(str->contains("the node websocket client is closed, code: 1008, reason: swoole close"));

    fp.close();
    unlink(TEST_LOG_FILE);
}

TEST(http_server, wrapper_request_callback_belongs_to_each_server) {
    std::string path;
    auto first = http_server::listen("127.0.0.1:0", [&path](Context &ctx) { path = ctx.request_path; });
    ASSERT_NE(first, nullptr);
    ON_SCOPE_EXIT {
        first->destroy();
    };

    auto second_path = std::make_shared<std::string>();
    std::weak_ptr<std::string> captured = second_path;
    auto second = http_server::listen("127.0.0.1:0", [second_path](Context &ctx) { *second_path = ctx.request_path; });
    ASSERT_NE(second, nullptr);
    second_path.reset();
    EXPECT_FALSE(captured.expired());
    second->destroy();
    second.reset();
    EXPECT_TRUE(captured.expired());

    // Drive the first listener's parser without starting two server loops in the same process.
    auto *session = first->get_session(1);
    session->id = 1;
    session->fd = first->get_primary_port()->get_fd();
    auto *conn = first->get_connection(session->fd);
    conn->active = 1;
    conn->session_id = session->id;
    RecvData request{};
    request.info.fd = session->id;
    request.data = "GET /first HTTP/1.1\r\nHost: localhost\r\n\r\n";
    request.info.len = strlen(request.data);
    ASSERT_EQ(first->onReceive(first.get(), &request), SW_OK);
    EXPECT_EQ(path, "/first");
}

TEST(http_server, wrapper_empty_response_keep_alive) {
    std::thread client_thread;
    auto server = http_server::listen("127.0.0.1:0", [](Context &ctx) {
        if (ctx.request_path == "/body") {
            ctx.end("OK");
            return;
        }
        if (ctx.request_path == "/header") {
            ctx.setHeader("X-Test", ctx.query_string);
        } else if (ctx.request_path == "/explicit") {
            ctx.setHeader("content-length", "0");
        } else if (ctx.request_path == "/204") {
            ctx.setStatusCode(SW_HTTP_NO_CONTENT);
        } else if (ctx.request_path == "/304") {
            ctx.setStatusCode(SW_HTTP_NOT_MODIFIED);
        } else if (ctx.request_path == "/chunked") {
            ctx.setHeader("transfer-encoding", "chunked");
            ctx.end("0\r\n\r\n");
            return;
        }
        ctx.end("");
    });
    ASSERT_NE(server, nullptr);
    server->worker_num = 1;
    server->onWorkerStart = [&client_thread](Server *server, Worker *) {
        client_thread = std::thread([server]() {
            swoole_signal_block_all();
            ON_SCOPE_EXIT {
                kill(server->get_master_pid(), SIGTERM);
            };
            SyncClient client(SW_SOCK_TCP);
            ASSERT_TRUE(client.connect(TEST_HOST, server->get_primary_port()->port, 2));
            auto request = [&](const std::string &line, size_t body_size = 0) {
                const auto wire = line + " HTTP/1.1\r\nHost: localhost\r\n\r\n";
                EXPECT_EQ(client.send(wire), wire.size());
                std::string response;
                char buf[256];
                while (true) {
                    auto n = client.recv(buf, sizeof(buf));
                    if (n <= 0) {
                        break;
                    }
                    response.append(buf, n);
                    auto end = response.find("\r\n\r\n");
                    if (end != std::string::npos && response.size() >= end + 4 + body_size) {
                        break;
                    }
                }
                return response;
            };
            ASSERT_EQ(request("GET /empty"), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            for (size_t line_size : {1023, 1024, 4096}) {
                const std::string value(line_size - (sizeof("X-Test: \r\n") - 1), 'x');
                EXPECT_EQ(request("GET /header?" + value),
                          "HTTP/1.1 200 OK\r\nX-Test: " + value + "\r\nContent-Length: 0\r\n\r\n");
            }
            EXPECT_EQ(request("GET /body", 2), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
            EXPECT_EQ(request("GET /explicit"), "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
            EXPECT_EQ(request("HEAD /empty"), "HTTP/1.1 200 OK\r\n\r\n");
            EXPECT_EQ(request("HEAD /body"), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
            EXPECT_EQ(request("GET /204"), "HTTP/1.1 204 No Content\r\n\r\n");
            EXPECT_EQ(request("GET /304"), "HTTP/1.1 304 Not Modified\r\n\r\n");
            EXPECT_EQ(request("GET /chunked", 5), "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n");
            const std::string close_request = "GET /empty HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            ASSERT_EQ(client.send(close_request), close_request.size());
            char buf[128];
            const auto n = client.recv(buf, sizeof(buf), MSG_WAITALL);
            ASSERT_GT(n, 0);
            EXPECT_EQ(std::string(buf, n), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            EXPECT_EQ(client.recv(buf, sizeof(buf)), 0);
        });
    };
    server->start();
    client_thread.join();
}

TEST(http_server, parser1) {
    std::thread t;
    string file = test::get_root_path() + "/core-tests/fuzz/cases/req1.bin";
    auto server = http_server::listen(":0", [](Context &ctx) {
        EXPECT_EQ(ctx.form_data.size(), 3);
        ctx.end("DONE");
    });
    server->worker_num = 1;
    server->onWorkerStart = [&t, &file](Server *server, Worker *worker) {
        t = std::thread([server, &file]() {
            swoole_signal_block_all();
            File fp(file, O_RDONLY);
            EXPECT_TRUE(fp.ready());
            auto str = fp.read_content();
            SyncClient c(SW_SOCK_TCP);
            c.connect(TEST_HOST, server->get_primary_port()->port);
            c.send(str->value(), str->get_length());
            char buf[1024];
            auto n = c.recv(buf, sizeof(buf));
            c.close();
            std::string resp(buf, n);

            EXPECT_TRUE(resp.find("200 OK") != resp.npos);

            kill(server->get_master_pid(), SIGTERM);
        });
    };
    server->start();
    t.join();
}

TEST(http_server, parser2) {
    std::thread t;
    auto server = http_server::listen(":0", [](Context &ctx) {
        EXPECT_EQ(ctx.form_data.size(), 3);
        ctx.end("DONE");
    });
    server->worker_num = 1;
    server->get_primary_port()->set_package_max_length(64 * 1024);
    server->upload_max_filesize = 1024 * 1024;
    server->onWorkerStart = [&t](Server *server, Worker *worker) {
        t = std::thread([server]() {
            swoole_signal_block_all();
            string file = test::get_root_path() + "/core-tests/fuzz/cases/req2.bin";
            File fp(file, O_RDONLY);
            EXPECT_TRUE(fp.ready());
            auto str = fp.read_content();
            SyncClient c(SW_SOCK_TCP);
            c.connect(TEST_HOST, server->get_primary_port()->port);
            c.send(str->value(), str->get_length());
            char buf[1024];
            auto n = c.recv(buf, sizeof(buf));
            c.close();
            std::string resp(buf, n);

            EXPECT_TRUE(resp.find("200 OK") != resp.npos);

            kill(server->get_master_pid(), SIGTERM);
        });
    };
    server->start();
    t.join();
}

static std::string make_multipart_upload_body(const std::string &boundary,
                                              const std::string &content,
                                              const std::string &probe_file,
                                              bool include_reserved_header,
                                              bool include_name = true) {
    std::string body;
    if (include_reserved_header) {
        body.append("--").append(boundary).append("\r\n");
        body.append("Content-Disposition: form-data; name=\"evil\"\r\n");
        body.append("Swoole-Upload-File: ").append(probe_file).append("\r\n");
        body.append("\r\nignored\r\n");
    }
    body.append("--").append(boundary).append("\r\n");
    body.append("Content-Disposition: form-data;");
    if (include_name) {
        body.append(" name=\"file\";");
    }
    body.append(" filename=\"test.txt\"\r\n");
    body.append("Content-Type: text/plain\r\n\r\n");
    body.append(content).append("\r\n--").append(boundary).append("--\r\n");
    return body;
}

static std::string make_multipart_upload_request(const std::string &boundary, const std::string &body) {
    std::string request;
    request.append("POST /upload HTTP/1.1\r\n");
    request.append("Host: 127.0.0.1\r\n");
    request.append("Connection: close\r\n");
    request.append("Content-Type: multipart/form-data; boundary=").append(boundary).append("\r\n");
    request.append("Content-Length: ").append(std::to_string(body.length())).append("\r\n\r\n");
    request.append(body);
    return request;
}

static void check_single_upload(Context &ctx, const std::string &probe_file, const std::string &content) {
    EXPECT_EQ(ctx.files.count("\"evil\""), 0);
    EXPECT_EQ(ctx.files.size(), 1);
    auto file = ctx.files.find("\"file\"");
    EXPECT_NE(file, ctx.files.end());
    if (file == ctx.files.end()) {
        ctx.end(TEST_STR);
        return;
    }
    const auto &file_path = file->second;
    EXPECT_NE(file_path, probe_file);
    auto file_content = file_get_contents(file_path);
    if (file_content) {
        EXPECT_EQ(file_content->to_std_string(), content);
    } else {
        ADD_FAILURE();
    }
    EXPECT_TRUE(file_exists(probe_file));
    ctx.end(TEST_STR);
}

TEST(http_server, collect_upload_paths_without_metadata) {
    // the request line is invalid on purpose: collection must not depend on the headers being parseable
    std::string request = "POST/ HTTP/1.1\r\nX Y: z\r\n\r\n--review\r\nContent-Disposition: form-data; filename=\"missing-name.txt\"\r\n"
                       "Swoole-Upload-File: /tmp/generated-first\r\n\r\nignored\r\n"
                       "--review\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\n"
                       "Swoole-Upload-File: /tmp/client-value\r\n"
                       "--review\r\nContent-Disposition: form-data; name=\"last\"; filename=\"last.txt\"\r\n"
                       "Swoole-Upload-File: /tmp/generated-last\r\n\r\nignored\r\n--review--\r\n";
    std::vector<std::string> paths;
    EXPECT_TRUE(http_server::collect_upload_tmpfiles(request.c_str(), request.length(), &paths));
    EXPECT_EQ(paths, (std::vector<std::string>{"/tmp/generated-first", "/tmp/generated-last"}));
}

TEST(http_server, upload_flush_failure) {
    if (!file_exists("/dev/full")) {
        GTEST_SKIP() << "requires /dev/full";
    }
    FILE *fp = fopen("/dev/full", "wb");
    ASSERT_NE(fp, nullptr);
    char buffer[1024];
    ASSERT_EQ(setvbuf(fp, buffer, _IOFBF, sizeof(buffer)), 0);
    EXPECT_EQ(fwrite("x", 1, 1, fp), 1);
    EXPECT_FALSE(http_server::close_upload_file(fp));
    EXPECT_EQ(fp, nullptr);
}

TEST(http_server, wrapper_multipart_header_limit) {
    std::thread t;
    auto server = http_server::listen(":0", [](Context &ctx) { ctx.end("ACCEPTED"); });
    server->worker_num = 1;
    server->onWorkerStart = [&t](Server *server, Worker *worker) {
        t = std::thread([server]() {
            swoole_signal_block_all();
            for (size_t excess = 0; excess < 2; excess++) {
                std::string body = "--review\r\nX-Test: " + std::string(SW_HTTP_HEADER_MAX_SIZE - 6 + excess, 'A') +
                                   "\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\nvalue\r\n--review--\r\n";
                std::string request = make_multipart_upload_request("review", body);
                SyncClient c(SW_SOCK_TCP);
                EXPECT_TRUE(c.connect(TEST_HOST, server->get_primary_port()->port));
                c.send(request.c_str(), request.length());
                char buffer[1024];
                std::string response;
                ssize_t n;
                while ((n = c.recv(buffer, sizeof(buffer))) > 0) {
                    response.append(buffer, n);
                }
                EXPECT_NE(response.find(excess == 0 ? "200 OK" : "400 Bad Request"), std::string::npos);
                c.close();
            }
            kill(server->get_master_pid(), SIGTERM);
        });
    };
    server->start();
    t.join();
}

TEST(http_server, upload_reserved_header) {
    std::thread t;
    std::string probe_file = std::string(TEST_TMP_FILE) + ".upload_marker." + std::to_string(getpid());
    std::string upload_content = "direct upload body";
    auto server = http_server::listen(
        ":0", [&probe_file, &upload_content](Context &ctx) { check_single_upload(ctx, probe_file, upload_content); });
    server->worker_num = 1;
    server->onWorkerStart = [&t, &probe_file, &upload_content](Server *server, Worker *worker) {
        t = std::thread([server, &probe_file, &upload_content]() {
            swoole_signal_block_all();
            if (!file_put_contents(probe_file, SW_STRL("probe"))) {
                ADD_FAILURE();
                kill(server->get_master_pid(), SIGTERM);
                return;
            }

            std::string boundary = "------------------------d3f990cdce762596";
            std::string body = make_multipart_upload_body(boundary, upload_content, probe_file, true);
            std::string request = make_multipart_upload_request(boundary, body);
            SyncClient c(SW_SOCK_TCP);
            c.connect(TEST_HOST, server->get_primary_port()->port);
            c.send(request.c_str(), request.length());
            char buf[1024] = {};
            auto n = c.recv(buf, sizeof(buf));
            c.close();
            std::string resp(buf, n);

            EXPECT_TRUE(resp.find("200 OK") != resp.npos);
            EXPECT_TRUE(file_exists(probe_file));
            if (file_exists(probe_file)) {
                unlink(probe_file.c_str());
            }

            kill(server->get_master_pid(), SIGTERM);
        });
    };
    server->start();
    t.join();
}

TEST(http_server, upload_preprocessed_file) {
    std::thread t;
    std::string probe_file = std::string(TEST_TMP_FILE) + ".upload_marker." + std::to_string(getpid());
    std::string upload_content(80 * 1024, 'A');
    auto server = http_server::listen(":0", [&probe_file, &upload_content](Context &ctx) {
        EXPECT_EQ(ctx.headers["X-Whitespace"], "alpha \t beta");
        check_single_upload(ctx, probe_file, upload_content);
    });
    server->worker_num = 1;
    server->get_primary_port()->set_package_max_length(64 * 1024);
    server->upload_max_filesize = 1024 * 1024;
    server->onWorkerStart = [&t, &probe_file, &upload_content](Server *server, Worker *worker) {
        t = std::thread([server, &probe_file, &upload_content]() {
            swoole_signal_block_all();
            if (!file_put_contents(probe_file, SW_STRL("probe"))) {
                ADD_FAILURE();
                kill(server->get_master_pid(), SIGTERM);
                return;
            }

            std::string boundary = "------------------------d3f990cdce762596";
            std::string body = make_multipart_upload_body(boundary, upload_content, probe_file, false);
            std::string request = "POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
                                  "Content-Type: multipart/form-data; boundary=" +
                                  boundary + " \t\r\nX-Whitespace: \talpha \t beta \t \r\nContent-Length: " +
                                  std::to_string(body.length()) + "\r\n\r\n" + body;
            SyncClient c(SW_SOCK_TCP);
            c.connect(TEST_HOST, server->get_primary_port()->port);
            c.send(request.c_str(), request.length());
            char buf[1024] = {};
            auto n = c.recv(buf, sizeof(buf));
            c.close();
            std::string resp(buf, n);

            EXPECT_TRUE(resp.find("200 OK") != resp.npos);
            EXPECT_TRUE(file_exists(probe_file));
            if (file_exists(probe_file)) {
                unlink(probe_file.c_str());
            }

            kill(server->get_master_pid(), SIGTERM);
        });
    };
    server->start();
    t.join();
}

TEST(http_server, reject_preprocessed_file_without_name) {
    std::thread t;
    std::string upload_tmp_dir = "/tmp/swoole_upload_marker_" + std::to_string(getpid());
    ASSERT_EQ(mkdir(upload_tmp_dir.c_str(), 0700), 0);
    std::string upload_content(80 * 1024, 'A');
    auto server = http_server::listen(":0", [](Context &ctx) {
        ADD_FAILURE();
        ctx.end(TEST_STR);
    });
    server->worker_num = 1;
    server->get_primary_port()->set_package_max_length(64 * 1024);
    server->upload_max_filesize = 1024 * 1024;
    server->upload_tmp_dir = upload_tmp_dir;
    server->onWorkerStart = [&t, &upload_content](Server *server, Worker *worker) {
        t = std::thread([server, &upload_content]() {
            swoole_signal_block_all();
            std::string boundary = "------------------------d3f990cdce762596";
            std::string body = make_multipart_upload_body(boundary, upload_content, "", false, false);
            std::string request = make_multipart_upload_request(boundary, body);
            SyncClient c(SW_SOCK_TCP);
            c.connect(TEST_HOST, server->get_primary_port()->port);
            c.send(request.c_str(), request.length());
            char buf[1024] = {};
            auto n = c.recv(buf, sizeof(buf));
            c.close();
            std::string resp(buf, n);

            EXPECT_TRUE(resp.find("400 Bad Request") != resp.npos);

            kill(server->get_master_pid(), SIGTERM);
        });
    };
    server->start();
    t.join();
    // The response can arrive before ContextImpl unlinks the generated upload file. Check after shutdown
    // so request cleanup is complete; recursive_rmdir still fails if any temporary file was leaked.
    EXPECT_EQ(test::recursive_rmdir(upload_tmp_dir.c_str()), 1);
}

TEST(http_server, clean_preprocessed_duplicate_files) {
    std::thread t;
    std::string upload_tmp_dir = "/tmp/swoole_upload_duplicate_" + std::to_string(getpid());
    ASSERT_EQ(mkdir(upload_tmp_dir.c_str(), 0700), 0);
    auto server = http_server::listen(":0", [](Context &ctx) {
        EXPECT_EQ(ctx.files.size(), 1);
        EXPECT_EQ(ctx.files.count("\"file\""), 1);
        ctx.end(TEST_STR);
    });
    server->worker_num = 1;
    server->get_primary_port()->set_package_max_length(64 * 1024);
    server->upload_max_filesize = 1024 * 1024;
    server->upload_tmp_dir = upload_tmp_dir;
    server->onWorkerStart = [&t](Server *server, Worker *worker) {
        t = std::thread([server]() {
            swoole_signal_block_all();
            std::string boundary = "------------------------d3f990cdce762596";
            std::string body;
            auto append_file = [&body, &boundary](const char *name, char content) {
                body.append("--").append(boundary).append("\r\n");
                body.append("Content-Disposition: form-data;");
                body.append(" name=\"").append(name).append("\";");
                body.append(" filename=\"test.txt\"\r\n");
                body.append("Content-Type: text/plain\r\n\r\n");
                body.append(32 * 1024, content).append("\r\n");
            };
            append_file("file", 'B');
            append_file("file", 'C');
            body.append("--").append(boundary).append("--\r\n");

            std::string request = make_multipart_upload_request(boundary, body);
            SyncClient c(SW_SOCK_TCP);
            c.connect(TEST_HOST, server->get_primary_port()->port);
            c.send(request.c_str(), request.length());
            char buf[1024] = {};
            auto n = c.recv(buf, sizeof(buf));
            c.close();
            std::string resp(buf, n);

            EXPECT_TRUE(resp.find("200 OK") != resp.npos);

            kill(server->get_master_pid(), SIGTERM);
        });
    };
    server->start();
    t.join();
    EXPECT_EQ(test::recursive_rmdir(upload_tmp_dir.c_str()), 1);
}

TEST(http_server, wrapper_multipart_completion) {
    std::thread t;
    auto server = http_server::listen(":0", [](Context &ctx) {
        ctx.setHeader("Connection", "close");
        if (ctx.request_path == "/state") {
            ctx.end(std::to_string(ctx.post_form_urlencoded) + ":" + std::to_string(ctx.form_data.size()) + ":" +
                    std::to_string(ctx.files.size()) + ":" + ctx.body);
        } else {
            ctx.end("DONE");
        }
    });
    server->worker_num = 1;
    server->onWorkerStart = [&t](Server *server, Worker *worker) {
        t = std::thread([server]() {
            swoole_signal_block_all();
            auto send_request = [server](const std::string &request) {
                SyncClient c(SW_SOCK_TCP);
                c.connect(TEST_HOST, server->get_primary_port()->port);
                c.send(request);
                char buf[1024];
                std::string response;
                ssize_t n;
                // The response headers and body are sent separately, and Connection: close makes EOF the boundary.
                while ((n = c.recv(buf, sizeof(buf))) > 0) {
                    response.append(buf, n);
                }
                c.close();
                EXPECT_FALSE(response.empty());
                return response;
            };

            std::string response = send_request(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=empty\r\n"
                "Content-Length: 0\r\nConnection: close\r\n\r\n");
            EXPECT_NE(response.find("200 OK"), response.npos);
            EXPECT_NE(response.find("DONE"), response.npos);

            std::string body = "--incomplete\r\nContent-Disposition: form-data; name=\"unfinished";
            response = send_request(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=incomplete\r\n"
                "Content-Length: " +
                std::to_string(body.length()) + "\r\nConnection: close\r\n\r\n" + body);
            EXPECT_NE(response.find("400 Bad Request"), response.npos);
            EXPECT_EQ(response.find("DONE"), response.npos);

            response = send_request("POST /state HTTP/1.1\r\nHost: localhost\r\n"
                                    "Content-Type: multipart/form-data; boundary=old\r\n"
                                    "Content-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nraw");
            EXPECT_NE(response.find("200 OK"), response.npos);
            EXPECT_NE(response.find("0:0:0:raw"), response.npos);

            response = send_request("POST /state HTTP/1.1\r\nHost: localhost\r\n"
                                    "Content-Type: application/x-www-form-urlencoded\r\n"
                                    "Content-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nraw");
            EXPECT_NE(response.find("200 OK"), response.npos);
            EXPECT_NE(response.find("0:0:0:raw"), response.npos);
            kill(server->get_master_pid(), SIGTERM);
        });
    };
    server->start();
    t.join();
}

TEST(http_server, preprocess_oversized_multipart_header) {
    std::thread t;
    auto server = http_server::listen(":0", [](Context &ctx) { ctx.end("UNEXPECTED"); });
    server->worker_num = 1;
    // package_max_length cannot be lower than 64K, so the body must remain larger.
    server->get_primary_port()->set_package_max_length(64 * 1024);
    server->upload_max_filesize = 256 * 1024;
    server->onWorkerStart = [&t](Server *server, Worker *worker) {
        t = std::thread([server]() {
            swoole_signal_block_all();
            const std::string boundary = "oversized-header";
            std::string header_value(SW_HTTP_HEADER_MAX_SIZE, 'A');
            std::string first_value(4096, 'B');
            std::string body_prefix = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"first\"\r\n\r\n" +
                                      first_value + "\r\n--" + boundary + "\r\nX-Test: ";
            std::string body_suffix =
                "\r\nContent-Disposition: form-data; name=\"second\"\r\n\r\nvalue\r\n--" + boundary + "--\r\n";
            std::string body = body_prefix + header_value + body_suffix;
            std::string headers =
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=" + boundary +
                "\r\nContent-Length: " + std::to_string(body.length()) + "\r\nConnection: close\r\n\r\n";
            size_t split = header_value.length() / 2;
            SyncClient c(SW_SOCK_TCP);
            c.connect(TEST_HOST, server->get_primary_port()->port);
            // The complete first part opens the preprocessor gate while the second header is still incomplete.
            // Keeping its first fragment in this write makes the next write cross the accumulated limit.
            c.send(headers + body_prefix + header_value.substr(0, split));
            usleep(10000);
            c.send(header_value.substr(split) + body_suffix);
            char buf[1024];
            std::string response;
            ssize_t n;
            while ((n = c.recv(buf, sizeof(buf))) > 0) {
                response.append(buf, n);
            }
            c.close();
            EXPECT_NE(response.find("400 Bad Request"), response.npos);
            // The worker response detects if this request no longer enters the upload preprocessor.
            EXPECT_EQ(response.find("UNEXPECTED"), response.npos);
            kill(server->get_master_pid(), SIGTERM);
        });
    };
    server->start();
    t.join();
}

TEST(http_server, upload) {
    std::thread t;
    auto server = http_server::listen(":0", [](Context &ctx) {
        EXPECT_EQ(ctx.files.size(), 1);
        ctx.setStatusCode(200);
        ctx.setHeader("Connection", "close");
        ASSERT_EQ(ctx.request_path, "/upload");
        ASSERT_EQ(ctx.query_string, "test=curl");
        ctx.end(TEST_STR);
    });
    server->worker_num = 1;
    server->get_primary_port()->set_package_max_length(2 * 1024 * 1024);
    server->onWorkerStart = [&t](Server *server, Worker *worker) {
        t = std::thread([server]() {
            swoole_signal_block_all();
            string jpg_path = test::get_jpg_file();
            string str_1 = "curl -s -S -H 'Transfer-Encoding: chunked' -F \"file=@" + jpg_path + "\" http://";
            string command =
                str_1 + TEST_HOST + ":" + to_string(server->get_primary_port()->port) + "/upload?test=curl";

            pid_t pid2;
            int pipe = swoole_shell_exec(command.c_str(), &pid2, 0);
            usleep(200000);
            char buf[1024] = {};
            read(pipe, buf, sizeof(buf) - 1);
            ASSERT_STREQ(buf, TEST_STR);

            kill(server->get_master_pid(), SIGTERM);
        });
    };
    server->start();
    t.join();
}

TEST(http_server, max_request_size) {
    std::thread t;
    auto server = http_server::listen(":0", [](Context &ctx) {
        EXPECT_EQ(ctx.files.size(), 1);
        ctx.setStatusCode(200);
        ctx.setHeader("Connection", "close");
        ASSERT_EQ(ctx.request_path, "/upload");
        ASSERT_EQ(ctx.query_string, "test=curl");
        ctx.end(TEST_STR);
    });
    server->worker_num = 1;
    server->get_primary_port()->set_package_max_length(128 * 1024);
    server->onWorkerStart = [&t](Server *server, Worker *worker) {
        t = std::thread([server]() {
            swoole_signal_block_all();
            string jpg_path = test::get_jpg_file();
            string str_1 = "curl -i -s -S -F \"file=@" + jpg_path + "\" http://";
            string command =
                str_1 + TEST_HOST + ":" + to_string(server->get_primary_port()->port) + "/upload?test=curl";

            pid_t pid2;
            int pipe = swoole_shell_exec(command.c_str(), &pid2, 0);
            usleep(200000);
            char buf[1024] = {};
            read(pipe, buf, sizeof(buf) - 1);
            ASSERT_TRUE(strstr(buf, "413 Request Entity Too Large") != nullptr);

            kill(server->get_master_pid(), SIGTERM);
        });
    };
    server->start();
    t.join();
}

TEST(http_server, heartbeat) {
    Server *server = test_http_server();
    server->heartbeat_check_interval = 0;
    auto port = server->get_primary_port();
    port->set_package_max_length(1024);
    port->heartbeat_idle_time = 2;

    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };

        sleep(1);
        port = server->get_primary_port();
        httplib::Client cli(TEST_HOST, port->port);
        cli.set_keep_alive(true);
        auto resp = cli.Get("/");
        ASSERT_EQ(resp->status, 200);
        ASSERT_EQ(resp->body, string("hello world"));
        sleep(10);
        resp = cli.Get("/");
        ASSERT_EQ(resp, nullptr);
    }
}

TEST(http_server, overflow) {
    Server *server = test_http_server();
    auto port = server->get_primary_port();

    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };

        sleep(1);
        port = server->get_primary_port();
        httplib::Client cli(TEST_HOST, port->port);
        cli.set_keep_alive(true);
        auto resp = cli.Get("/");
        ASSERT_EQ(resp->status, 200);
        ASSERT_EQ(resp->body, string("hello world"));
        resp = cli.Get("/overflow");
        ASSERT_EQ(resp, nullptr);
    }
}

TEST(http_server, process) {
    Server *server = test_http_server();
    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };

        sleep(1);
        auto port = server->get_primary_port();
        httplib::Client cli(TEST_HOST, port->port);
        cli.set_keep_alive(true);
        auto resp = cli.Get("/");
        ASSERT_EQ(resp->status, 200);
        ASSERT_EQ(resp->body, string("hello world"));

        resp = cli.Get("/");
        ASSERT_EQ(resp->status, 200);
        ASSERT_EQ(resp->body, string("hello world"));
    }
}

TEST(http_server, process1) {
    Server *server = test_http_server();
    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };
        sleep(1);
        auto port = server->get_primary_port();
        httplib::Client cli(TEST_HOST, port->port);
        cli.set_keep_alive(true);
        auto resp = cli.Get("/index.html");
        ASSERT_EQ(resp->status, 200);
        ASSERT_EQ(resp->body, string("hello world"));

        sleep(1);
        resp = cli.Get("/examples/test.jpg");
        ASSERT_EQ(resp->status, 200);
    }
}

TEST(http_server, redundant_callback) {
    Server *server = test_http_server(Server::DISPATCH_IDLE_WORKER);
    server->onConnect = [](Server *serv, DataHead *info) -> int { return 0; };
    server->onClose = [](Server *serv, DataHead *info) -> int { return 0; };
    server->onBufferFull = [](Server *serv, DataHead *info) -> int { return 0; };
    server->onBufferEmpty = [](Server *serv, DataHead *info) -> int { return 0; };

    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        ASSERT_EQ(server->onConnect, nullptr);
        ASSERT_EQ(server->onClose, nullptr);
        ASSERT_EQ(server->onBufferFull, nullptr);
        ASSERT_EQ(server->onBufferEmpty, nullptr);
        exit(0);
    }

    if (pid > 0) {
        sleep(2);
        kill(server->get_master_pid(), SIGTERM);
    }
}

TEST(http_server, pause) {
    Server *server = test_http_server();
    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };

        sleep(1);
        auto port = server->get_primary_port();
        httplib::Client cli(TEST_HOST, port->port);
        cli.set_keep_alive(true);
        auto resp = cli.Get("/pause");
        ASSERT_NE(resp, nullptr);
        ASSERT_EQ(resp->status, 200);
        ASSERT_EQ(resp->body, string("hello world"));

        resp = cli.Get("/");
        ASSERT_EQ(resp, nullptr);
    }
}

TEST(http_server, sni) {
    Server *server = test_http_server(Server::DISPATCH_FDMOD, true);
    ListenPort *port = server->get_primary_port();
    port->set_ssl_cert_file(test::get_ssl_dir() + "/server.crt");
    port->set_ssl_key_file(test::get_ssl_dir() + "/server.key");
    auto sni_ssl_ctx = port->dup_ssl_context();
    sni_ssl_ctx->set_cert_file(test::get_ssl_dir() + "/sni_server_cs_cert.pem");
    sni_ssl_ctx->set_key_file(test::get_ssl_dir() + "/sni_server_cs_key.pem");
    port->ssl_add_sni_cert("localhost", sni_ssl_ctx);
    port->set_ssl_protocols(0);
    port->ssl_init();

    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };

        string port_num = to_string(server->get_primary_port()->get_port());

        sleep(1);
        pid_t pid2;
        string command = "curl https://localhost:" + port_num + " -k -vvv --stderr /tmp/wwwsnitestcom.txt";
        swoole_shell_exec(command.c_str(), &pid2, 0);
        sleep(1);

        stringstream buffer;
        ifstream wwwsnitestcom;
        wwwsnitestcom.open("/tmp/wwwsnitestcom.txt");
        ASSERT_TRUE(wwwsnitestcom.is_open());
        buffer << wwwsnitestcom.rdbuf();
        wwwsnitestcom.close();
        string response(buffer.str());
        ASSERT_TRUE(response.find("CN=cs.php.net") != string::npos);

        string command2 = "curl https://127.0.0.1:" + port_num + " -k -vvv --stderr /tmp/wwwsnitest2com.txt";
        swoole_shell_exec(command2.c_str(), &pid2, 0);
        sleep(1);

        stringstream buffer2;
        ifstream wwwsnitest2com;
        wwwsnitest2com.open("/tmp/wwwsnitest2com.txt");
        ASSERT_TRUE(wwwsnitest2com.is_open());
        buffer2 << wwwsnitest2com.rdbuf();
        string response2(buffer2.str());
        wwwsnitest2com.close();
        ASSERT_TRUE(response2.find("CN=127.0.0.1") != string::npos);
    }
}

TEST(http_server, bad_request) {
    Server *server = test_http_server();

    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };
        sleep(1);

        string str_1 = "curl -X UNKNOWN http://";
        string str_2 = ":";
        string str_3 = " -k -vvv --stderr /tmp/bad_request.txt";
        string host = TEST_HOST;
        string port = to_string(server->get_primary_port()->port);
        string command = str_1 + host + str_2 + port + str_3;

        pid_t pid2;
        swoole_shell_exec(command.c_str(), &pid2, 0);
        sleep(1);

        stringstream buffer;
        ifstream bad_request;
        bad_request.open("/tmp/bad_request.txt");
        ASSERT_TRUE(bad_request.is_open());
        buffer << bad_request.rdbuf();
        string response(buffer.str());
        bad_request.close();
        ASSERT_TRUE(response.find("400 Bad Request") != string::npos);
    }
}

TEST(http_server, chunked) {
    Server *server = test_http_server(Server::DISPATCH_FDMOD, false, 1, Server::MODE_BASE);

    std::thread t;
    server->onStart = [&](Server *_server) {
        t = std::thread([server]() {
            swoole_signal_block_all();
            usleep(300000);

            string jpg_path = test::get_jpg_file();
            string str_1 = "curl -s -S -H 'Transfer-Encoding: chunked' -F \"file=@" + jpg_path + "\" http://";
            string str_2 = ":";
            string host = TEST_HOST;
            string port = to_string(server->get_primary_port()->port);
            string command = str_1 + host + str_2 + port;

            pid_t pid2;
            int pipe = swoole_shell_exec(command.c_str(), &pid2, 0);
            sleep(1);

            char buf[1024] = {};
            read(pipe, buf, sizeof(buf) - 1);
            ASSERT_STREQ(buf, "hello world");
            kill(server->get_master_pid(), SIGTERM);
        });
    };

    server->start();
    t.join();
    delete server;
}

TEST(http_server, max_queued_bytes) {
    Server *server = test_http_server();
    server->max_queued_bytes = 100;

    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };

        sleep(1);

        string jpg_path = test::get_jpg_file();
        string str_1 = "curl -s -S -H 'Transfer-Encoding: chunked' -F \"file=@" + jpg_path + "\" http://";
        string command = str_1 + TEST_HOST + ":" + to_string(server->get_primary_port()->port);

        pid_t pid2;
        int pipe = swoole_shell_exec(command.c_str(), &pid2, 0);
        sleep(1);

        char buf[1024] = {};
        read(pipe, buf, sizeof(buf) - 1);
        ASSERT_STREQ(buf, "hello world");
    }

    test::wait_all_child_processes();
}

TEST(http_server, dispatch_func_return_error_worker_id) {
    Server *server = test_http_server();
    server->dispatch_func = [](Server *serv, Connection *conn, SendData *data) -> int {
        return data->info.fd % 2 == 0 ? Server::DISPATCH_RESULT_DISCARD_PACKET
                                      : Server::DISPATCH_RESULT_CLOSE_CONNECTION;
    };
    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    };

    if (pid > 0) {
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };
        sleep(1);
        auto port = server->get_primary_port();
        httplib::Client cli(TEST_HOST, port->port);
        cli.set_read_timeout(1, 0);
        auto resp = cli.Get("/");
        ASSERT_EQ(resp, nullptr);
        resp = cli.Get("/");
        ASSERT_EQ(resp, nullptr);
    }
}

TEST(http_server, client_ca) {
    Server *server = test_http_server(Server::DISPATCH_FDMOD, true);
    ListenPort *port = server->get_primary_port();
    port->set_ssl_cert_file(test::get_ssl_dir() + "/server.crt");
    port->set_ssl_key_file(test::get_ssl_dir() + "/server.key");
    port->set_ssl_verify_peer(true);
    port->set_ssl_allow_self_signed(true);
    port->set_ssl_cafile(test::get_ssl_dir() + "/ca.crt");
    port->ssl_init();

    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        string port_num = to_string(server->get_primary_port()->port);

        sleep(1);
        pid_t pid2;
        string client_cert = " --cert " + test::get_ssl_dir() + "/client.crt";
        string client_key = " --key " + test::get_ssl_dir() + "/client.key";
        string command = "curl https://127.0.0.1:" + port_num + " " + client_cert + client_key +
                         " -k -vvv --stderr /tmp/client_ca.txt";
        swoole_shell_exec(command.c_str(), &pid2, 0);
        sleep(1);

        stringstream buffer;
        ifstream client_ca;
        client_ca.open("/tmp/client_ca.txt");
        ASSERT_TRUE(client_ca.is_open());
        buffer << client_ca.rdbuf();
        client_ca.close();
        string response(buffer.str());
        ASSERT_TRUE(response.find("200 OK") != response.npos);

        kill(server->get_master_pid(), SIGTERM);
    }
}

static bool request_with_if_range_header(const char *date_format, std::string port) {
    struct stat file_stat;
    std::string file_path = test::get_root_path() + "/docs/swoole-logo.svg";
    stat(file_path.c_str(), &file_stat);
    time_t file_mtime = file_stat.st_mtim.tv_sec;
    struct tm *time_info = gmtime(&file_mtime);

    char temp[128] = {0};
    strftime(temp, sizeof(temp), date_format, time_info);

    string str_1 = "curl http://";
    string host = TEST_HOST;
    string str_2 = ":";
    string str_3 = "/docs/swoole-logo.svg -k -vvv --stderr /tmp/http_range.txt ";
    string headers = "-H 'Range: bytes=0-500' -H 'If-Range: ";
    string command = str_1 + host + str_2 + port + str_3 + headers + string(temp) + "'";

    pid_t pid;
    close(swoole_shell_exec(command.c_str(), &pid, 0));
    sleep(2);

    stringstream buffer;
    ifstream http_range;
    http_range.open("/tmp/http_range.txt");
    if (!http_range.is_open()) {
        return false;
    }

    buffer << http_range.rdbuf();
    string response(buffer.str());
    http_range.close();
    return response.find("206 Partial Content") != string::npos && response.find("Content-Length: 501") != string::npos;
}

TEST(http_server, http_range) {
    Server *server = test_http_server();
    server->static_handler.autoindex = true;
    server->static_handler.add_location("/docs");

    pid_t pid = fork();

    if (pid == 0) {
        server->start();
        exit(0);
    }

    if (pid > 0) {
        sleep(1);
        ON_SCOPE_EXIT {
            kill(server->get_master_pid(), SIGTERM);
        };

        string port = to_string(server->get_primary_port()->port);
        ASSERT_TRUE(request_with_if_range_header(SW_HTTP_RFC1123_DATE_GMT, port));
        ASSERT_TRUE(request_with_if_range_header(SW_HTTP_RFC1123_DATE_UTC, port));
        ASSERT_TRUE(request_with_if_range_header(SW_HTTP_RFC850_DATE, port));
        ASSERT_TRUE(request_with_if_range_header(SW_HTTP_ASCTIME_DATE, port));
    }
}

static bool request_with_diff_range(std::string port, std::string range) {
    string str_1 = "curl -X GET http://";
    string host = TEST_HOST;
    string str_2 = ":";
    string str_3 = "/docs/swoole-logo.svg -k -vvv --stderr /tmp/http_range.txt ";
    string headers = "-H 'Range: bytes=" + range;
    string command = str_1 + host + str_2 + port + str_3 + headers + "'";

    pid_t pid;
    close(swoole_shell_exec(command.c_str(), &pid, 0));

    sleep(2);
    stringstream buffer;
    ifstream http_range;
    http_range.open("/tmp/http_range.txt");
    if (!http_range.is_open()) {
        return false;
    }

    buffer << http_range.rdbuf();
    string response(buffer.str());
    http_range.close();
    return response.find("206 Partial Content") != string::npos;
}

TEST(http_server, http_range2) {
    Server *server = test_http_server();
    server->static_handler.add_location("/docs");
    server->static_handler.add_index_file("swoole-logo.svg");

    pid_t pid = test::spawn_exec([&]() { server->start(); });

    ASSERT_TRUE(request_with_diff_range(to_string(server->get_primary_port()->port), "0-15"));
    ASSERT_TRUE(request_with_diff_range(to_string(server->get_primary_port()->port), "16-31"));
    ASSERT_TRUE(request_with_diff_range(to_string(server->get_primary_port()->port), "-16"));
    ASSERT_TRUE(request_with_diff_range(to_string(server->get_primary_port()->port), "128-"));
    ASSERT_TRUE(request_with_diff_range(to_string(server->get_primary_port()->port), "0-0,-1"));

    usleep(100000);
    kill(pid, SIGTERM);

    int status;
    ASSERT_EQ(waitpid(pid, &status, 0), pid);
}

// it is always last test
TEST(http_server, abort_connection) {
    Server serv(Server::MODE_PROCESS);
    serv.worker_num = 2;
    auto max_sockets = SwooleG.max_sockets;
    SwooleG.max_sockets = 2;
    serv.set_max_connection(1);
    sw_logger()->set_level(SW_LOG_WARNING);

    ListenPort *port = serv.add_port(SW_SOCK_TCP, TEST_HOST, 0);
    ASSERT_NE(port, nullptr);
    port->open_http_protocol = true;

    auto port_dgram = serv.add_port(SW_SOCK_TCP, TEST_HOST, 0);
    ASSERT_NE(port_dgram, nullptr);

    serv.create();

    Mutex lock(true);
    lock.lock();

    thread th([&serv, port, &lock]() {
        swoole_signal_block_all();
        lock.lock();

        int n = 16;
        SyncClient *clients[n];

        SW_LOOP_N(n) {
            clients[i] = new SyncClient(SW_SOCK_TCP);
            clients[i]->connect(TEST_HOST, port->port, -1);
        }

        httplib::Client cli(TEST_HOST, port->port);
        auto resp = cli.Get("/");
        EXPECT_EQ(resp, nullptr);

        SW_LOOP_N(n) {
            delete clients[i];
        }
        serv.shutdown();
    });

    serv.onStart = [&lock](Server *serv) { lock.unlock(); };

    serv.onReceive = [&](Server *server, RecvData *req) -> int { return SW_OK; };
    serv.start();

    SwooleG.max_sockets = max_sockets;
    th.join();
}

TEST(http_server, EncodeDecodeBasic) {
    const char *input = "Hello World!";
    size_t len = strlen(input);

    char *encoded = swoole::http_server::url_encode(input, len);
    EXPECT_STREQ(encoded, "Hello%20World%21");

    size_t decoded_len = swoole::http_server::url_decode(encoded, strlen(encoded));

    EXPECT_EQ(decoded_len, strlen(input));
    EXPECT_STREQ(encoded, input);

    sw_free(encoded);
}

TEST(http_server, EncodeDecodeWithSpecialChars) {
    const char *input = "C++ Programming & C#";
    size_t len = strlen(input);

    char *encoded = swoole::http_server::url_encode(input, len);
    EXPECT_STREQ(encoded, "C%2B%2B%20Programming%20%26%20C%23");

    size_t decoded_len = swoole::http_server::url_decode(encoded, strlen(encoded));

    EXPECT_EQ(decoded_len, strlen(input));
    EXPECT_STREQ(encoded, "C++ Programming & C#");

    sw_free(encoded);
}

TEST(http_server, get_method) {
    ASSERT_EQ(swoole::http_server::get_method(SW_STRL("POST")), SW_HTTP_POST);
    ASSERT_EQ(swoole::http_server::get_method(SW_STRL("GET")), SW_HTTP_GET);
    ASSERT_EQ(swoole::http_server::get_method(SW_STRL("HEAD")), SW_HTTP_HEAD);
    // Non-uppercase spellings are not the corresponding standard methods.
    ASSERT_EQ(swoole::http_server::get_method(SW_STRL("post")), -1);
    ASSERT_EQ(swoole::http_server::get_method(SW_STRL("get")), -1);
    ASSERT_EQ(swoole::http_server::get_method(SW_STRL("head")), -1);
    ASSERT_EQ(swoole::http_server::get_method(SW_STRL("HeAd")), -1);
    ASSERT_EQ(swoole::http_server::get_method(SW_STRL("OPTIONS")), SW_HTTP_OPTIONS);
}

TEST(http_server, get_method_str) {
    ASSERT_STREQ(swoole::http_server::get_method_string(SW_HTTP_POST), "POST");
    ASSERT_STREQ(swoole::http_server::get_method_string(SW_HTTP_GET), "GET");
    ASSERT_STREQ(swoole::http_server::get_method_string(SW_HTTP_OPTIONS), "OPTIONS");
}

TEST(http_server, has_expect_header) {
    swoole::http_server::Request req{};
    req.buffer_ = sw_tg_buffer();

    req.buffer_->append("HTTP/1.1 200 OK\r\n"
                        "Cache-Control: no-cache\r\n"
                        "Connection: close\r\n"
                        "Content-Length: 0\r\n"
                        "Content-Type: text/html\r\n"
                        "Pragma: no-cache\r\n\r\n");
    ASSERT_FALSE(req.has_expect_header());

    req.buffer_->clear();
    req.buffer_->append("POST /submit HTTP/1.1\r\n"
                        "Host: www.example.com\r\n"
                        "Content-Type: application/json\r\n"
                        "Content-Length: 1000000\r\n"
                        "Expect: 100-continue\r\n\r\n");
    ASSERT_TRUE(req.has_expect_header());

    req.buffer_->clear();
    req.buffer_->append("POST /submit HTTP/1.1\r\n"
                        "Host: www.example.com\r\n"
                        "Content-Length: 1000000\r\n"
                        "Expect:\t100-continue\r\n\r\n");
    ASSERT_TRUE(req.has_expect_header());
}

TEST(http_server, header_scan_rejects_an_offset_beyond_the_buffer) {
    String buffer("GET / HTTP/1.1\r\n\r\n");
    swoole::http_server::Request request;
    request.buffer_ = &buffer;
    buffer.offset = buffer.length + 1;
    EXPECT_EQ(request.get_header_length(), SW_ERR);
    EXPECT_EQ(buffer.offset, buffer.length + 1);
    request.buffer_ = nullptr;
}

TEST(http_server, fragmented_header_terminator_preserves_scan_offset) {
    for (const size_t prefix : {size_t(0), size_t(31), size_t(64), size_t(255)}) {
        const std::string header = "GET / HTTP/1.1\r\nX-Test: " + std::string(prefix, 'x') + "\r\n\r\n";
        const std::string packet = header + "body\r\n\r\n";
        for (size_t split = 0; split <= packet.size(); split++) {
            String buffer(packet.substr(0, split));
            swoole::http_server::Request request;
            request.buffer_ = &buffer;
            const int result = request.get_header_length();
            if (split < header.size()) {
                ASSERT_EQ(result, SW_ERR);
                ASSERT_EQ(buffer.offset, split >= 4 ? split - 3 : 0);
                buffer.append(packet.data() + split, packet.size() - split);
                ASSERT_EQ(request.get_header_length(), SW_OK);
            } else {
                ASSERT_EQ(result, SW_OK);
            }
            EXPECT_EQ(request.header_length_, header.size());
            EXPECT_EQ(buffer.offset, header.size());
            request.buffer_ = nullptr;
        }
    }
}

TEST(http_server, duplicate_content_type) {
    do {
        swoole::http_server::Request request;
        request.buffer_ = new String("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; "
                                     "boundary=test\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n");

        ASSERT_EQ(request.get_protocol(), SW_OK);
        ASSERT_EQ(request.get_header_length(), SW_OK);
        request.parse_header_info();
        ASSERT_EQ(request.form_data_, nullptr);
        delete request.buffer_;
        request.buffer_ = nullptr;
    } while (0);
    do {
        swoole::http_server::Request request;
        request.buffer_ = new String("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\n"
                                     "Content-Type: multipart/form-data; boundary=test\r\nContent-Length: 0\r\n\r\n");

        ASSERT_EQ(request.get_protocol(), SW_OK);
        ASSERT_EQ(request.get_header_length(), SW_OK);
        request.parse_header_info();
        ASSERT_NE(request.form_data_, nullptr);
        delete request.buffer_;
        request.buffer_ = nullptr;
    } while (0);
}

TEST(http_server, header_value_whitespace) {
    swoole::http_server::Request request;
    request.buffer_ = new String("POST / HTTP/1.1\r\n"
                                 "Host: localhost\r\n"
                                 "Connection:\tkeep-alive\r\n"
                                 "Content-Type:\tmultipart/form-data; boundary=test\r\n"
                                 "\r\n");

    ASSERT_EQ(request.get_protocol(), SW_OK);
    ASSERT_EQ(request.get_header_length(), SW_OK);
    request.parse_header_info();
    EXPECT_TRUE(request.keep_alive);
    EXPECT_NE(request.form_data_, nullptr);
    delete request.buffer_;
    request.buffer_ = nullptr;
}

TEST(http_server, invalid_multipart_boundary) {
    swoole::http_server::Request request;
    Server server(Server::MODE_BASE);
    request.buffer_ = new String(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data\r\nContent-Length: 1\r\n\r\nx");

    ASSERT_EQ(request.get_protocol(), SW_OK);
    ASSERT_EQ(request.get_header_length(), SW_OK);
    request.parse_header_info();
    ASSERT_NE(request.form_data_, nullptr);
    ASSERT_FALSE(request.init_multipart_parser(&server));
    ASSERT_EQ(request.form_data_, nullptr);
    delete request.buffer_;
    request.buffer_ = nullptr;
}

TEST(http_server, get_status_message) {
    size_t n = sizeof(http_server::list_of_status_code) / sizeof(int);
    SW_LOOP_N(n) {
        auto code = http_server::list_of_status_code[i];
        if (code == -1) {
            break;
        }
        auto error = http_server::get_status_message(code);
        auto str = String(error);
        ASSERT_TRUE(str.starts_with(std::to_string(code) + " "));
    }

    auto error = swoole::http_server::get_status_message(999);
    auto str = String(error);
    ASSERT_TRUE(str.equals(std::to_string(999) + " Unknown Status"));
}

static swoole::http_server::Request req;

static void SetRequestContent(const std::string &str) {
    delete req.buffer_;
    req = {};
    req.buffer_ = new String(str);
};

static void SetRequestContent(String *str) {
    delete req.buffer_;
    req.buffer_ = str;
};

TEST(http_server, request_line_scan_preserves_fragmented_targets_and_versions) {
    for (const size_t length : {size_t(1), size_t(15), size_t(16), size_t(31), size_t(64), size_t(1024)}) {
        const std::string target = "/" + std::string(length, 'a') + "?x=%20";
        const std::string wire = "POST   " + target + "  HTTP/1.0\r\n";
        for (size_t split = 0; split <= wire.size(); split++) {
            String buffer(wire.substr(0, split));
            swoole::http_server::Request request;
            request.buffer_ = &buffer;
            const int result = request.get_protocol();
            if (split < wire.find("HTTP/1.0") + 8) {
                EXPECT_EQ(result, SW_ERR);
                EXPECT_FALSE(request.excepted);
                EXPECT_EQ(request.method, 0);
                buffer.append(wire.data() + split, wire.size() - split);
                EXPECT_EQ(request.get_protocol(), SW_OK);
            } else {
                EXPECT_EQ(result, SW_OK);
            }
            EXPECT_EQ(request.method, SW_HTTP_POST);
            EXPECT_EQ(request.version, SW_HTTP_VERSION_10);
            EXPECT_EQ(std::string(buffer.str + request.url_offset_, request.url_length_), target);
            request.buffer_ = nullptr;
        }
        for (char invalid : {'\r', '\n'}) {
            String buffer("GET " + target + invalid + "bad HTTP/1.1\r\n");
            swoole::http_server::Request request;
            request.buffer_ = &buffer;
            EXPECT_EQ(request.get_protocol(), SW_ERR);
            EXPECT_TRUE(request.excepted);
            request.buffer_ = nullptr;
        }
    }
}

TEST(http_server, header_preparse_skips_ignored_lines_without_changing_framing) {
    const std::string ignored = "X-Long: " + std::string(2048, 'a') + " Content-Length: 999\r\n";
    for (const std::string &headers :
         {"Connection: keep-alive\r\nContent-Length: 7\r\n" + ignored,
          ignored + "cOnNeCtIoN: keep-alive\r\ncontent-length: 7\r\n",
          ignored + "Connection: keep-alive\r\nContent-Length: 7\r\nContent-Length: 7\r\n"}) {
        String buffer("POST / HTTP/1.1\r\n" + headers + "\r\n");
        swoole::http_server::Request request;
        request.buffer_ = &buffer;
        ASSERT_EQ(request.get_protocol(), SW_OK);
        ASSERT_EQ(request.get_header_length(), SW_OK);
        request.parse_header_info();
        EXPECT_FALSE(request.excepted);
        EXPECT_TRUE(request.known_length);
        EXPECT_EQ(request.content_length_, 7);
        EXPECT_TRUE(request.keep_alive);
        request.buffer_ = nullptr;
    }
    // A bare LF must not turn text inside an ignored value into a header.
    String buffer("POST / HTTP/1.1\r\nX-Test: ignored\nContent-Length: 99\r\nContent-Length: 7\r\n\r\n");
    swoole::http_server::Request request;
    request.buffer_ = &buffer;
    ASSERT_EQ(request.get_protocol(), SW_OK);
    ASSERT_EQ(request.get_header_length(), SW_OK);
    request.parse_header_info();
    EXPECT_FALSE(request.excepted);
    EXPECT_EQ(request.content_length_, 7);
    request.buffer_ = nullptr;
}

TEST(http_server, get_protocol) {
    static auto request = &req;
    // 测试有效的 GET 请求
    {
        SetRequestContent("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n");
        ASSERT_EQ(request->get_protocol(), SW_OK);
        EXPECT_EQ(request->method, SW_HTTP_GET);
        EXPECT_EQ(request->version, SW_HTTP_VERSION_11);

        std::string url(request->buffer_->str + request->url_offset_, request->url_length_);
        EXPECT_EQ(url, "/index.html");
    }

    // 超长 URL
    {
        auto s = new String();
        s->append("GET /home/explore/?a=");
        s->append_random_bytes(swoole_rand(1024, 2048), 1);
        s->append(" HTTP/1.1\r\n");
        s->append("Host: 127.0.0.1\r\n");
        s->append("Connection: keep-alive\r\n");
        s->append("Cache-Control: max-age=0\r\n\r\n");
        SetRequestContent(s);
        ASSERT_EQ(request->get_protocol(), SW_OK);
        EXPECT_EQ(request->method, SW_HTTP_GET);
        EXPECT_EQ(request->version, SW_HTTP_VERSION_11);

        std::string url(request->buffer_->str + request->url_offset_, request->url_length_);
        EXPECT_EQ(url.substr(0, url.find('?')), "/home/explore/");
    }

    // 测试有效的 POST 请求
    {
        SetRequestContent("POST /submit HTTP/1.0\r\nContent-Type: application/json\r\n\r\n{\"key\":\"value\"}");

        ASSERT_EQ(request->get_protocol(), SW_OK);
        EXPECT_EQ(request->method, SW_HTTP_POST);
        EXPECT_EQ(request->version, SW_HTTP_VERSION_10);

        std::string url(request->buffer_->str + request->url_offset_, request->url_length_);
        EXPECT_EQ(url, "/submit");
    }
    // 测试 PUT 方法
    {
        SetRequestContent("PUT /resource HTTP/1.1\r\nContent-Type: text/plain\r\n\r\nNew content");

        ASSERT_EQ(request->get_protocol(), SW_OK);
        EXPECT_EQ(request->method, SW_HTTP_PUT);
        EXPECT_EQ(request->version, SW_HTTP_VERSION_11);

        std::string url(request->buffer_->str + request->url_offset_, request->url_length_);
        EXPECT_EQ(url, "/resource");
    }

    // 测试 HTTP2 前言
    {
        SetRequestContent(SW_HTTP2_PRI_STRING);

        ASSERT_EQ(request->get_protocol(), SW_OK);
        EXPECT_EQ(request->method, SW_HTTP_PRI);
    }

    // 测试无效的请求 - 太短
    {
        SetRequestContent("GET /");

        ASSERT_EQ(request->get_protocol(), SW_ERR);
        EXPECT_EQ(request->excepted, 0);  // wait more data
    }

    // 测试无效的请求 - 未知方法
    {
        SetRequestContent("UNKNOWN /path HTTP/1.1\r\n");

        ASSERT_EQ(request->get_protocol(), SW_ERR);
        EXPECT_EQ(request->excepted, 1);
    }

    // 测试无效的请求 - 缺少 URL
    {
        SetRequestContent("UPDATE  HTTP/1.1\r\n");

        ASSERT_EQ(request->get_protocol(), SW_ERR);
        EXPECT_EQ(request->excepted, 1);
    }

    // 测试无效的请求 - 无效的 HTTP 版本
    {
        SetRequestContent("GET /index.html HTTP/2.0\r\n");

        ASSERT_EQ(request->get_protocol(), SW_ERR);
        EXPECT_EQ(request->excepted, 1);
    }

    // 测试无效的请求 - 缺少 HTTP 版本
    {
        SetRequestContent("UNSUBSCRIBE /index.html\r\n");

        ASSERT_EQ(request->get_protocol(), SW_ERR);
        EXPECT_EQ(request->excepted, 1);
    }

    // 测试复杂 URL
    {
        SetRequestContent("GET /search?q=test&page=1#results HTTP/1.1\r\n");

        ASSERT_EQ(request->get_protocol(), SW_OK);
        EXPECT_EQ(request->method, SW_HTTP_GET);

        std::string url(request->buffer_->str + request->url_offset_, request->url_length_);
        EXPECT_EQ(url, "/search?q=test&page=1#results");
    }

    // 测试多余空格
    {
        SetRequestContent("GET    /index.html    HTTP/1.1\r\n");

        ASSERT_EQ(request->get_protocol(), SW_OK);
        EXPECT_EQ(request->method, SW_HTTP_GET);
        EXPECT_EQ(request->version, SW_HTTP_VERSION_11);

        std::string url(request->buffer_->str + request->url_offset_, request->url_length_);
        EXPECT_EQ(url, "/index.html");
    }
}

TEST(http_server, all_method) {
    static auto request = &req;
    SW_LOOP_N(SW_HTTP_PRI + 4) {
        auto str = http_server::get_method_string(i);
        if (i == 0 || i > SW_HTTP_PRI) {
            ASSERT_EQ(str, nullptr);
        } else {
            SetRequestContent(str + std::string(" / HTTP/1.1\r\nHost: example.com\r\n\r\n"));
            if (i == SW_HTTP_PRI) {
                ASSERT_EQ(request->get_protocol(), SW_ERR);
                EXPECT_EQ(request->excepted, true);
            } else {
                ASSERT_EQ(request->get_protocol(), SW_OK);
                EXPECT_EQ(request->method, i);
            }
        }
    }
}

TEST(http_server, parse_multipart_boundary) {
    char *boundary_str;
    int boundary_len;
    {
        const char *input = "Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryX";
        size_t length = strlen(input);
        size_t offset = 30;  // 从 "boundary=" 之前开始

        ASSERT_TRUE(parse_multipart_boundary(input, length, offset, &boundary_str, &boundary_len));
        EXPECT_EQ(std::string(boundary_str, boundary_len), "----WebKitFormBoundaryX");
    }

    // 测试带引号的 boundary
    {
        const char *input = "Content-Type: multipart/form-data; boundary=\"----WebKitFormBoundaryX\"";
        size_t length = strlen(input);
        size_t offset = 30;

        ASSERT_TRUE(parse_multipart_boundary(input, length, offset, &boundary_str, &boundary_len));
        EXPECT_EQ(std::string(boundary_str, boundary_len), "----WebKitFormBoundaryX");
    }

    // 测试带空格的格式
    {
        const char *input = "Content-Type: multipart/form-data; boundary = ----WebKitFormBoundaryX";
        size_t length = strlen(input);
        size_t offset = 30;

        ASSERT_FALSE(parse_multipart_boundary(input, length, offset, &boundary_str, &boundary_len));
        EXPECT_EQ(std::string(boundary_str, boundary_len), "----WebKitFormBoundaryX");
    }

    // 测试 boundary 后有其他参数
    {
        const char *input = "Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryX; charset=UTF-8";
        size_t length = strlen(input);
        size_t offset = 30;

        ASSERT_TRUE(parse_multipart_boundary(input, length, offset, &boundary_str, &boundary_len));
        EXPECT_EQ(std::string(boundary_str, boundary_len), "----WebKitFormBoundaryX");
    }

    // 测试 boundary 前有其他参数
    {
        const char *input = "Content-Type: multipart/form-data; charset=UTF-8; boundary=----WebKitFormBoundaryX";
        size_t length = strlen(input);
        size_t offset = 30;

        ASSERT_TRUE(parse_multipart_boundary(input, length, offset, &boundary_str, &boundary_len));
        EXPECT_EQ(std::string(boundary_str, boundary_len), "----WebKitFormBoundaryX");
    }

    // RFC 2046: at most 70 characters
    for (size_t len : {70, 71, 254, 255}) {
        std::string input = "Content-Type: multipart/form-data; boundary=" + std::string(len, 'A');
        ASSERT_EQ(parse_multipart_boundary(input.c_str(), input.length(), 30, &boundary_str, &boundary_len), len <= 70);
    }

    // 测试空 boundary
    {
        const char *input = "Content-Type: multipart/form-data; boundary=";
        size_t length = strlen(input);
        size_t offset = 30;

        ASSERT_FALSE(parse_multipart_boundary(input, length, offset, &boundary_str, &boundary_len));
    }

    // 测试空引号 boundary
    {
        const char *input = "Content-Type: multipart/form-data; boundary=\"\"";
        size_t length = strlen(input);
        size_t offset = 30;

        ASSERT_FALSE(parse_multipart_boundary(input, length, offset, &boundary_str, &boundary_len));
    }

    // 测试没有 boundary 参数
    {
        const char *input = "Content-Type: multipart/form-data; charset=UTF-8";
        size_t length = strlen(input);
        size_t offset = 30;

        ASSERT_FALSE(parse_multipart_boundary(input, length, offset, &boundary_str, &boundary_len));
    }

    // 测试大小写不敏感
    {
        const char *input = "Content-Type: multipart/form-data; BOUNDARY=----WebKitFormBoundaryX";
        size_t length = strlen(input);
        size_t offset = 30;

        ASSERT_TRUE(parse_multipart_boundary(input, length, offset, &boundary_str, &boundary_len));
        EXPECT_EQ(std::string(boundary_str, boundary_len), "----WebKitFormBoundaryX");
    }

    // 测试 offset 为 0 的情况
    {
        const char *input = "boundary=----WebKitFormBoundaryX";
        size_t length = strlen(input);
        size_t offset = 0;

        ASSERT_TRUE(parse_multipart_boundary(input, length, offset, &boundary_str, &boundary_len));
        EXPECT_EQ(std::string(boundary_str, boundary_len), "----WebKitFormBoundaryX");
    }

    // 测试超出范围的 offset
    {
        const char *input = "Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryX";
        size_t length = strlen(input);
        size_t offset = length + 1;

        ASSERT_FALSE(parse_multipart_boundary(input, length, offset, &boundary_str, &boundary_len));
    }
}

TEST(http_server, get_package_length) {
    network::Socket fake_sock;
    PacketLength pl{};
    Connection conn{};

    Server serv(Server::MODE_BASE);
    serv.worker_num = 1;

    ListenPort *port = serv.add_port(SW_SOCK_TCP, TEST_HOST, 0);
    ASSERT_NE(port, nullptr);
    port->open_http_protocol = true;
    port->open_http2_protocol = true;
    port->init_protocol();
    ASSERT_EQ(port->protocol.package_length_size, SW_HTTP2_FRAME_HEADER_SIZE);

    port->open_websocket_protocol = true;
    port->init_protocol();
    ASSERT_EQ(port->protocol.get_package_length_size, http_server::get_package_length_size);

    fake_sock.fd = port->get_fd();
    fake_sock.object = &conn;
    fake_sock.socket_type = port->type;
    fake_sock.get_name();

    conn.info = fake_sock.info;
    conn.session_id = 2025;

    ASSERT_EQ(serv.create(), SW_OK);

    // websocket
    sw_tg_buffer()->clear();
    conn.websocket_status = websocket::STATUS_ACTIVE;
    ASSERT_EQ(http_server::get_package_length_size(&fake_sock), SW_WEBSOCKET_FRAME_HEADER_SIZE);
    ASSERT_TRUE(websocket::encode(sw_tg_buffer(), SW_STRL(TEST_STR), websocket::OPCODE_TEXT, websocket::FLAG_FIN));
    pl.buf = sw_tg_buffer()->str;
    pl.buf_size = sw_tg_buffer()->length;
    ASSERT_EQ(http_server::get_package_length(&port->protocol, &fake_sock, &pl),
              SW_WEBSOCKET_HEADER_LEN + strlen(TEST_STR));

    for (auto status : {websocket::STATUS_HANDSHAKE, websocket::STATUS_CLOSING, websocket::STATUS_HANDSHAKE_FAILED}) {
        conn.websocket_status = status;
        ASSERT_EQ(http_server::get_package_length_size(&fake_sock), 0);
        ASSERT_EQ(http_server::get_package_length(&port->protocol, &fake_sock, &pl), SW_ERR);
    }

    // http2
    sw_tg_buffer()->clear();
    conn.http2_stream = 1;
    conn.websocket_status = 0;
    ASSERT_EQ(http_server::get_package_length_size(&fake_sock), SW_HTTP2_FRAME_HEADER_SIZE);
    http2::Settings settings_1{};
    http2::init_settings(&settings_1);
    sw_tg_buffer()->length = http2::pack_setting_frame(sw_tg_buffer()->str, settings_1, false);
    pl.buf = sw_tg_buffer()->str;
    pl.buf_size = sw_tg_buffer()->length;

    ASSERT_GT(sw_tg_buffer()->length, 16);
    ASSERT_EQ(http_server::get_package_length(&port->protocol, &fake_sock, &pl), sw_tg_buffer()->length);

    // http1.1
    conn.websocket_status = 0;
    conn.http2_stream = 0;
    ASSERT_EQ(http_server::get_package_length_size(&fake_sock), 0);
    ASSERT_EQ(http_server::get_package_length(&port->protocol, &fake_sock, &pl), SW_ERR);

    String str(swoole_get_last_error_msg());
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_PROTOCOL_ERROR);
    ASSERT_TRUE(str.contains("unexpected protocol status of session"));
}

static void test_ssl_http(Server::Mode mode) {
    Server serv(mode);
    serv.worker_num = 1;
    swoole_set_log_level(SW_LOG_INFO);

    Mutex *lock = new Mutex(true);
    lock->lock();

    const int server_port = __LINE__ + TEST_PORT;
    ListenPort *port = serv.add_port((enum swSocketType)(SW_SOCK_TCP | SW_SOCK_SSL), TEST_HOST, server_port);
    if (!port) {
        swoole_warning("listen failed, [error=%d]", swoole_get_last_error());
        exit(2);
    }

    port->open_http_protocol = 1;
    port->set_ssl_cert_file(test::get_ssl_dir() + "/server.crt");
    port->set_ssl_key_file(test::get_ssl_dir() + "/server.key");
    port->ssl_context->http = 1;
    port->ssl_init();

    ASSERT_EQ(serv.create(), SW_OK);

    thread t1;

    serv.onStart = [&lock, &t1](Server *serv) {
        t1 = thread([=]() {
            swoole_signal_block_all();
            lock->lock();

            auto cmd = "curl -k https://127.0.0.1:" + std::to_string(server_port) + "/";
            pid_t pid;
            auto _pipe = swoole_shell_exec(cmd.c_str(), &pid, 1);
            String buf(1024);
            while (1) {
                auto n = read(_pipe, buf.str + buf.length, buf.size - buf.length);
                if (n > 0) {
                    buf.grow(n);
                    continue;
                }
                break;
            }

            close(_pipe);
            usleep(10000);

            ASSERT_TRUE(buf.contains(TEST_STR));

            serv->shutdown();
        });
    };

    serv.onWorkerStart = [&lock](Server *serv, Worker *worker) { lock->unlock(); };

    serv.onReceive = [](Server *serv, RecvData *req) -> int {
        SessionId fd = req->info.fd;
        auto resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + std::to_string(strlen(TEST_STR)) +
                    "\r\n\r\n" TEST_STR;
        serv->send(fd, resp.c_str(), resp.length());
        serv->close(fd);
        return SW_OK;
    };

    ASSERT_EQ(serv.start(), 0);

    t1.join();
    delete lock;
}

TEST(http_server, ssl) {
    test_ssl_http(Server::MODE_BASE);
}

TEST(http_server, fail) {
    Server serv(Server::MODE_BASE);
    serv.worker_num = 1;

    std::string bad_path;
    bad_path.resize(PATH_MAX + 4);
    ASSERT_FALSE(serv.static_handler.set_document_root(bad_path));
    ASSERT_ERREQ(SW_ERROR_NAME_TOO_LONG);

    std::string not_exists_path("/tmp/swoole-core-tests-not-exists");
    ASSERT_FALSE(serv.static_handler.set_document_root(not_exists_path));
    ASSERT_ERREQ(SW_ERROR_DIR_NOT_EXIST);
}
