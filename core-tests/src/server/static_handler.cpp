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
*/

#include "test_core.h"

#include <regex>

#define private public
#include "swoole_static_handler.h"
#undef private

using namespace swoole;
using namespace swoole::http_server;

TEST(static_handler, rewrite_first_match_does_not_chain) {
    StaticHandlerConfig config;
    config.add_rewrite_rule("/old/", "/new/");
    config.add_rewrite_rule("/new/", "/final/");

    StaticHandler handler(config, SW_STRL("/old/file.html"));
    EXPECT_TRUE(config.apply_rewrite_rules(&handler));
    EXPECT_EQ(handler.get_request_url(), "/new/file.html");
    EXPECT_EQ(handler.get_original_url(), "/old/file.html");

    StaticHandler miss(config, SW_STRL("/missing/file.html"));
    EXPECT_FALSE(config.apply_rewrite_rules(&miss));
    EXPECT_EQ(miss.get_request_url(), "/missing/file.html");
}

TEST(static_handler, rewrite_regex_replaces_all_captures) {
    StaticHandlerConfig config;
    config.add_rewrite_rule("~([0-9]+)~", "[$1]");

    StaticHandler handler(config, SW_STRL("/12/34.html"));
    EXPECT_TRUE(config.apply_rewrite_rules(&handler));
    EXPECT_EQ(handler.get_request_url(), "/[12]/[34].html");
}

TEST(static_handler, rewrite_regex_request_target_limit) {
    StaticHandlerConfig config;
    config.add_rewrite_rule("~^/item~", "/regex");
    const std::string query(SW_HTTP_REWRITE_REGEX_URL_MAX - strlen("/item?"), 'x');
    const std::string target = "/item?" + query;
    StaticHandler at_limit(config, target.data(), target.size());
    ASSERT_TRUE(config.apply_rewrite_rules(&at_limit));
    EXPECT_EQ(at_limit.get_request_url(), "/regex?" + query);

    const std::string longer = target + "y";
    StaticHandler over_limit(config, longer.data(), longer.size());
#ifdef SW_USE_PCRE2_STATIC_REWRITE
    ASSERT_TRUE(config.apply_rewrite_rules(&over_limit));
    EXPECT_EQ(over_limit.get_request_url(), "/regex?" + query + "y");
#else
    EXPECT_FALSE(config.apply_rewrite_rules(&over_limit));
    EXPECT_EQ(over_limit.get_request_url(), longer);
    config.add_rewrite_rule("/item", "/prefix");
    ASSERT_TRUE(config.apply_rewrite_rules(&over_limit));
    EXPECT_EQ(over_limit.get_request_url(), "/prefix?" + query + "y");
#endif
    EXPECT_EQ(over_limit.get_original_url(), longer);
}

TEST(static_handler, rewrite_regex_output_limit) {
    StaticHandlerConfig config;
    config.add_rewrite_rule("~^/large$~", std::string(SW_HTTP_HEADER_MAX_SIZE + 1, 'x'));
    config.add_rewrite_rule("/large", "/fallback");
    StaticHandler handler(config, SW_STRL("/large"));
    EXPECT_TRUE(handler.select());
    EXPECT_EQ(handler.status_code, SW_HTTP_SERVICE_UNAVAILABLE);
    EXPECT_EQ(handler.get_request_url(), "/large");
}

TEST(static_handler, rewrite_regex_backreference) {
    StaticHandlerConfig config;
    config.add_rewrite_rule(R"(~^/([a-z]+)/\1$~)", "/$1");
    StaticHandler handler(config, SW_STRL("/item/item"));
    ASSERT_TRUE(config.apply_rewrite_rules(&handler));
    EXPECT_EQ(handler.get_request_url(), "/item");
}

TEST(static_handler, rewrite_unchanged_regex_uses_next_rule) {
    StaticHandlerConfig config;
    config.add_rewrite_rule("~^/same$~", "/same");
    config.add_rewrite_rule("/same", "/fallback");

    StaticHandler handler(config, SW_STRL("/same"));
    EXPECT_TRUE(config.apply_rewrite_rules(&handler));
    EXPECT_EQ(handler.get_request_url(), "/fallback");
}

TEST(static_handler, rewrite_invalid_regex_is_ignored) {
    StaticHandlerConfig config;
    EXPECT_NO_THROW(config.add_rewrite_rule("~[~", "/invalid"));
    StaticHandler miss(config, SW_STRL("/source"));
    EXPECT_FALSE(config.apply_rewrite_rules(&miss));
    EXPECT_EQ(miss.get_request_url(), "/source");

    config.add_rewrite_rule("~^/source$~", "/target");
    StaticHandler handler(config, SW_STRL("/source"));
    EXPECT_TRUE(config.apply_rewrite_rules(&handler));
    EXPECT_EQ(handler.get_request_url(), "/target");
}

TEST(static_handler, rewrite_empty_regex_and_literal_pattern) {
    StaticHandlerConfig config;
    config.add_rewrite_rule("/literal.*", "/target");
    config.add_rewrite_rule("~~", "x");

    StaticHandler literal(config, SW_STRL("/literal.*file"));
    EXPECT_TRUE(config.apply_rewrite_rules(&literal));
    EXPECT_EQ(literal.get_request_url(), "/targetfile");

    StaticHandler empty(config, SW_STRL("/a"));
    EXPECT_TRUE(config.apply_rewrite_rules(&empty));
    EXPECT_EQ(empty.get_request_url(), "x/xax");
}

TEST(static_handler, rewrite_compiled_regex_is_shared_between_threads) {
    StaticHandlerConfig config;
    config.add_rewrite_rule("~^/item/([0-9]+)$~", "/static/$1.html");
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; i++) {
        threads.emplace_back([&config]() {
            for (int j = 0; j < 64; j++) {
                StaticHandler handler(config, SW_STRL("/item/42"));
                EXPECT_TRUE(config.apply_rewrite_rules(&handler));
                EXPECT_EQ(handler.get_request_url(), "/static/42.html");
            }
        });
    }
    for (auto &thread : threads) {
        thread.join();
    }
}

TEST(static_handler, set_filename_rejects_path_too_long) {
    StaticHandlerConfig config;
    StaticHandler handler(config, SW_STRL("/"));

    memset(handler.filename, 'a', sizeof(handler.filename));
    handler.l_filename = PATH_MAX - strlen("/index.html");
    handler.filename[handler.l_filename] = '\0';

    ASSERT_FALSE(handler.set_filename("index.html"));
}

TEST(static_handler, set_filename_accepts_path_with_room_for_null) {
    char dir_template[] = "/tmp/swoole-static-handler-XXXXXX";
    char *dir = mkdtemp(dir_template);
    ASSERT_NE(dir, nullptr);

    std::string index_file = std::string(dir) + "/index.html";
    FILE *fp = fopen(index_file.c_str(), "w");
    ASSERT_NE(fp, nullptr);
    ASSERT_GT(fputs("ok", fp), 0);
    ASSERT_EQ(fclose(fp), 0);

    StaticHandlerConfig config;
    StaticHandler handler(config, SW_STRL("/"));

    memcpy(handler.filename, dir, strlen(dir) + 1);
    handler.l_filename = strlen(dir);

    ASSERT_TRUE(handler.set_filename("index.html"));
    ASSERT_STREQ(handler.filename, index_file.c_str());

    unlink(index_file.c_str());
    rmdir(dir);
}

TEST(static_handler, range_errors_discard_complete_and_partial_plans) {
    StaticHandlerConfig config;
    StaticHandler handler(config, SW_STRL("/asset.txt"));
    handler.file_stat.st_size = 10;
    for (const char *range : {"bytes=word",
                              "bytes=0-1,word",
                              "bytes=0-1,4-5,word",
                              "bytes=0-1,",
                              "bytes=0-1,999999999999999999999999999999999999-",
                              "bytes=10-20",
                              "bytes=8-2"}) {
        SCOPED_TRACE(range);
        handler.parse_range("bytes=0-1,4-5", nullptr);
        ASSERT_EQ(handler.status_code, SW_HTTP_PARTIAL_CONTENT);
        handler.parse_range(range, nullptr);
        EXPECT_EQ(handler.status_code, SW_HTTP_RANGE_NOT_SATISFIABLE);
        EXPECT_TRUE(handler.get_tasks().empty());
        EXPECT_EQ(handler.get_content_length(), 0);
        EXPECT_TRUE(handler.get_end_part().empty());
    }
}

TEST(static_handler, range_boundaries_and_cost_limits) {
    StaticHandlerConfig config;
    StaticHandler handler(config, SW_STRL("/asset.txt"));
    handler.file_stat.st_size = 100;
    handler.parse_range("bytes=0-0,-1", nullptr);
    ASSERT_EQ(handler.status_code, SW_HTTP_PARTIAL_CONTENT);
    ASSERT_EQ(handler.get_tasks().size(), 2);
    EXPECT_EQ(handler.get_tasks()[0].offset, 0);
    EXPECT_EQ(handler.get_tasks()[1].offset, 99);
    size_t length = handler.get_end_part().length();
    for (const auto &part : handler.get_tasks()) {
        length += strlen(part.part_header) + part.length;
    }
    EXPECT_EQ(handler.get_content_length(), length);
    handler.parse_range("bytes=0-99,0-99", nullptr);
    EXPECT_EQ(handler.status_code, SW_HTTP_OK);
    EXPECT_EQ(handler.get_content_length(), 100);
    std::string ranges = "bytes=0-0";
    for (int i = 0; i < 16; ++i) {
        ranges += ",0-0";
    }
    handler.parse_range(ranges.c_str(), nullptr);
    EXPECT_EQ(handler.status_code, SW_HTTP_OK);
    handler.parse_range("bytes=-0", nullptr);
    EXPECT_EQ(handler.status_code, SW_HTTP_RANGE_NOT_SATISFIABLE);
    handler.file_stat.st_size = 0;
    handler.parse_range("bytes=0-0", nullptr);
    EXPECT_EQ(handler.status_code, SW_HTTP_OK);
    EXPECT_EQ(handler.get_content_length(), 0);
}

TEST(static_handler, http_dates_are_utc_and_strict) {
    const auto date = StaticHandler::get_date();
    ASSERT_EQ(date.length(), 29u);
    EXPECT_EQ(date.substr(25), " GMT");

    StaticHandlerConfig config;
    StaticHandler handler(config, SW_STRL("/asset.txt"));
    handler.file_stat.st_mtime = 1730000000;
    EXPECT_EQ(handler.get_date_last_modified(), "Sun, 27 Oct 2024 03:33:20 GMT");
    EXPECT_TRUE(handler.is_modified("Sun, 27 Oct 2024 03:33:20 GMT"));
    EXPECT_FALSE(handler.is_modified("Sun, 27 Oct 2024 02:33:20 GMT"));
    EXPECT_FALSE(handler.is_modified("Sun, 31 Feb 2024 03:33:20 GMT"));
    EXPECT_FALSE(handler.is_modified("Sun, 27 Oct 2024 03:33:20 GMT trailing"));
    EXPECT_FALSE(handler.is_modified_range("Sun, 27 Oct 2024 03:33:20 GMT"));
    EXPECT_TRUE(handler.is_modified_range("invalid"));
}

TEST(static_handler, preconditions_and_if_range_share_validators) {
    StaticHandlerConfig config;
    StaticHandler handler(config, SW_STRL("/asset.txt"));
    handler.file_stat.st_mtime = 1730000000;
    handler.file_stat.st_size = 10;
    const auto tag = handler.get_etag();
    EXPECT_EQ(handler.evaluate_preconditions("*", "", "", ""), SW_HTTP_OK);
    EXPECT_EQ(handler.evaluate_preconditions(tag, "invalid", "", ""), SW_HTTP_OK);
    EXPECT_EQ(handler.evaluate_preconditions("W/" + tag, "", "", ""), SW_HTTP_PRECONDITION_FAILED);
    EXPECT_EQ(handler.evaluate_preconditions("\"other\"", "", "*", ""), SW_HTTP_PRECONDITION_FAILED);
    EXPECT_EQ(handler.evaluate_preconditions("", "", "W/" + tag, ""), SW_HTTP_NOT_MODIFIED);
    EXPECT_EQ(handler.evaluate_preconditions("", "", "\"other\", " + tag, ""), SW_HTTP_NOT_MODIFIED);
    EXPECT_EQ(handler.evaluate_preconditions("", "", "\"other\"", "Sun, 27 Oct 2024 03:33:20 GMT"), SW_HTTP_OK);
    EXPECT_EQ(handler.evaluate_preconditions("", "Sun, 27 Oct 2024 02:33:20 GMT", "", ""), SW_HTTP_PRECONDITION_FAILED);
    EXPECT_FALSE(handler.is_modified_range(tag));
    EXPECT_TRUE(handler.is_modified_range("W/" + tag));
    EXPECT_TRUE(handler.is_modified_range("\"other\""));
    EXPECT_EQ(handler.evaluate_preconditions("", "", "   ", ""), SW_HTTP_OK);
}

TEST(static_handler, queued_ranges_keep_the_opened_file_after_rename) {
    char path[] = "/tmp/swoole-static-snapshot-XXXXXX";
    const int fd = mkstemp(path);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(write(fd, "original", 8), 8);
    close(fd);
    StaticHandlerConfig config;
    StaticHandler handler(config, SW_STRL("/asset.txt"));
    strcpy(handler.filename, path);
    handler.l_filename = strlen(path);
    ASSERT_TRUE(handler.open_file());
    const std::string moved = std::string(path) + ".old";
    ASSERT_EQ(rename(path, moved.c_str()), 0);
    ASSERT_TRUE(file_put_contents(path, "replacement", 11));
    auto *socket = make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    ASSERT_NE(socket, nullptr);
    ASSERT_EQ(socket->sendfile_async(handler.get_file(), 0, 2), SW_OK);
    ASSERT_EQ(socket->sendfile_async(handler.get_file(), 2, 6), SW_OK);
    auto *first = static_cast<network::SendfileRequest *>(socket->out_buffer->front()->value.ptr);
    EXPECT_EQ(first->get_file().get_fd(), handler.get_file()->get_fd());
    handler.file.reset();
    char bytes[8];
    ASSERT_EQ(first->get_file().pread(bytes, sizeof(bytes), 0), 8);
    EXPECT_EQ(std::string(bytes, sizeof(bytes)), "original");
    socket->free();
    unlink(path);
    unlink(moved.c_str());
}

TEST(static_handler, request_target_without_leading_slash_cannot_reach_sibling_of_document_root) {
    char root[] = "/tmp/swoole-static-docroot-XXXXXX";
    ASSERT_NE(mkdtemp(root), nullptr);
    const std::string sibling = std::string(root) + "2";
    ASSERT_EQ(mkdir(sibling.c_str(), 0755), 0);
    const std::string secret = sibling + "/secret.txt";
    ASSERT_TRUE(file_put_contents(secret.c_str(), "secret", 6));
    const std::string inside = std::string(root) + "/public.txt";
    ASSERT_TRUE(file_put_contents(inside.c_str(), "public", 6));

    StaticHandlerConfig config;
    config.enabled = true;
    ASSERT_TRUE(config.set_document_root(root));

    // "<docroot>" + "2/secret.txt" == "<docroot>2/secret.txt": the sibling directory must stay out of reach.
    StaticHandler sibling_handler(config, SW_STRL("2/secret.txt"));
    EXPECT_FALSE(sibling_handler.try_serve());

    StaticHandler encoded(config, SW_STRL("%32/secret.txt"));
    EXPECT_FALSE(encoded.try_serve());

    StaticHandler empty(config, "", 0);
    EXPECT_FALSE(empty.try_serve());

    StaticHandler ok(config, SW_STRL("/public.txt"));
    EXPECT_TRUE(ok.try_serve());
    EXPECT_EQ(ok.status_code, SW_HTTP_OK);

    unlink(inside.c_str());
    unlink(secret.c_str());
    rmdir(sibling.c_str());
    rmdir(root);
}

TEST(static_handler, location_match_does_not_survive_dot_segments_leaving_the_location) {
    char root[] = "/tmp/swoole-static-location-XXXXXX";
    ASSERT_NE(mkdtemp(root), nullptr);
    const std::string dir = std::string(root) + "/static";
    ASSERT_EQ(mkdir(dir.c_str(), 0755), 0);
    const std::string asset = dir + "/a.txt";
    ASSERT_TRUE(file_put_contents(asset.c_str(), "public", 6));
    // No MIME type: outside a location this file is left to the request handler.
    const std::string script = std::string(root) + "/app.php";
    ASSERT_TRUE(file_put_contents(script.c_str(), "<?php", 5));

    StaticHandlerConfig config;
    config.enabled = true;
    ASSERT_TRUE(config.set_document_root(root));
    config.add_location("/static");

    StaticHandler direct(config, SW_STRL("/app.php"));
    EXPECT_FALSE(direct.try_serve());

    StaticHandler escaped(config, SW_STRL("/static/../app.php"));
    EXPECT_FALSE(escaped.try_serve());

    StaticHandler encoded(config, SW_STRL("/static/%2e%2e/app.php"));
    EXPECT_FALSE(encoded.try_serve());

    // Dot segments that stay inside the location are still served.
    StaticHandler inside(config, SW_STRL("/static/./a.txt"));
    EXPECT_TRUE(inside.try_serve());
    EXPECT_EQ(inside.status_code, SW_HTTP_OK);

    StaticHandler back_inside(config, SW_STRL("/static/../static/a.txt"));
    EXPECT_TRUE(back_inside.try_serve());
    EXPECT_EQ(back_inside.status_code, SW_HTTP_OK);

    const std::string images = dir + "/images";
    ASSERT_EQ(mkdir(images.c_str(), 0755), 0);
    // Resolving the path leaves the narrower location but still matches the parent.
    for (bool reverse : {false, true}) {
        StaticHandlerConfig config;
        ASSERT_TRUE(config.set_document_root(root));
        config.add_location(reverse ? "/static/images" : "/static");
        config.add_location(reverse ? "/static" : "/static/images");
        StaticHandler nested(config, SW_STRL("/static/images/../a.txt"));
        EXPECT_TRUE(nested.try_serve());
        EXPECT_EQ(nested.status_code, SW_HTTP_OK);
        EXPECT_EQ(nested.get_filename_std_string(), config.get_document_root() + "/static/a.txt");
    }

    rmdir(images.c_str());
    unlink(script.c_str());
    unlink(asset.c_str());
    rmdir(dir.c_str());
    rmdir(root);
}
