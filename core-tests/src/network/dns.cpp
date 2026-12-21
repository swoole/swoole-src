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

#include "test_coroutine.h"

#include "swoole_file.h"
#include "swoole_socket.h"

#include "swoole_util.h"

#include <algorithm>
#include <atomic>

#ifdef SW_USE_CARES
#include <ares_version.h>
#endif

using namespace swoole;
using swoole::coroutine::Socket;
using swoole::coroutine::System;
using namespace swoole::test;

TEST(dns, lookup1) {
    test::coroutine::run([](void *arg) {
        auto list = swoole::coroutine::dns_lookup("www.baidu.com", AF_INET, 10);
        ASSERT_GE(list.size(), 1);
    });
}

TEST(dns, lookup_ipv6) {
    test::coroutine::run([](void *arg) {
        auto list = swoole::coroutine::dns_lookup("www.google.com", AF_INET6, 2);
        ASSERT_GE(list.size(), 1);
    });
}

TEST(dns, domain_not_found) {
    test::coroutine::run([](void *arg) {
        auto list = swoole::coroutine::dns_lookup("www.baidu.com-not-found", AF_INET, 2);
        ASSERT_EQ(list.size(), 0);
        ASSERT_EQ(swoole_get_last_error(), SW_ERROR_DNSLOOKUP_RESOLVE_FAILED);
    });
}

TEST(dns, bad_family) {
    test::coroutine::run([](void *arg) {
        auto list = swoole::coroutine::dns_lookup("www.google.com", 9999, 2);
        ASSERT_GE(list.size(), 1);
    });
}

TEST(dns, cancel) {
    // swoole_set_trace_flags(SW_TRACE_CARES);
    // swoole_set_log_level(SW_LOG_TRACE);
    test::coroutine::run([](void *arg) {
        auto co = Coroutine::get_current_safe();
        Coroutine::create([co](void *) {
            System::sleep(0.001);
            co->cancel();
        });
        auto list1 = swoole::coroutine::dns_lookup("www.baidu-not-found-for-cancel.com", AF_INET, 2);
        ASSERT_EQ(list1.size(), 0);
        ASSERT_EQ(swoole_get_last_error(), SW_ERROR_CO_CANCELED);
    });
}

TEST(dns, gethostbyname) {
    GethostbynameRequest req1(TEST_HTTP_DOMAIN, AF_INET);
    ASSERT_EQ(network::gethostbyname(&req1), 0);
    ASSERT_TRUE(network::Address::verify_ip(AF_INET, req1.addr));

    GethostbynameRequest req2(TEST_HTTP_DOMAIN, AF_INET6);
    ASSERT_EQ(network::gethostbyname(&req2), 0);
    ASSERT_TRUE(network::Address::verify_ip(AF_INET6, req2.addr));
}

TEST(dns, getaddrinfo) {
    GetaddrinfoRequest req("www.baidu.com", AF_INET, SOCK_STREAM, 0, "");
    ASSERT_EQ(network::getaddrinfo(&req), 0);
    ASSERT_GT(req.count, 0);

    std::vector<std::string> ip_list;
    req.parse_result(ip_list);

    for (auto &ip : ip_list) {
        ASSERT_TRUE(network::Address::verify_ip(AF_INET, ip));
    }
}

TEST(dns, getaddrinfo_without_service) {
    // An empty service must be treated as no service at all; musl rejects an empty string with EAI_SERVICE.
    GetaddrinfoRequest req("localhost", AF_INET, SOCK_STREAM, 0, "");
    ASSERT_EQ(network::getaddrinfo(&req), 0);
    ASSERT_GT(req.count, 0);

    std::vector<std::string> ip_list;
    req.parse_result(ip_list);
    ASSERT_NE(std::find(ip_list.begin(), ip_list.end(), "127.0.0.1"), ip_list.end());
}

TEST(dns, getaddrinfo_fail) {
    GetaddrinfoRequest req("www.baidu.com-not-exists", AF_INET, SOCK_STREAM, 0, "");
    ASSERT_EQ(network::getaddrinfo(&req), -1);
    ASSERT_EQ(req.error, EAI_NONAME);
}

TEST(dns, getaddrinfo_ipv6) {
    GetaddrinfoRequest req(TEST_HTTP_DOMAIN, AF_INET6, SOCK_STREAM, 0, "");
    ASSERT_EQ(network::getaddrinfo(&req), 0);
    ASSERT_GT(req.count, 0);

    DEBUG() << "result count: " << req.count << std::endl;

    std::vector<std::string> ip_list;
    req.parse_result(ip_list);

    for (auto &ip : ip_list) {
        ASSERT_TRUE(network::Address::verify_ip(AF_INET6, ip));
    }
}

TEST(dns, load_resolv_conf) {
    int port = get_random_port();

    auto ori_dns_server = swoole_get_dns_server();

    // with port
    std::string test_server = "127.0.0.1:" + std::to_string(port);  // fake dns server
    swoole_set_dns_server(test_server);
    auto dns_server = swoole_get_dns_server();
    ASSERT_STREQ(dns_server.host.c_str(), "127.0.0.1");
    ASSERT_EQ(dns_server.port, port);

    // invalid port
    test_server = "127.0.0.1:808088";
    swoole_set_dns_server(test_server);
    dns_server = swoole_get_dns_server();
    ASSERT_EQ(dns_server.port, SW_DNS_SERVER_PORT);

    ASSERT_TRUE(swoole_load_resolv_conf());
    dns_server = swoole_get_dns_server();
    ASSERT_EQ(dns_server.host, ori_dns_server.host);
    ASSERT_EQ(dns_server.port, ori_dns_server.port);
}

TEST(dns, load_resolv_conf_empty_nameserver) {
    std::string resolv_conf = "/tmp/swoole_resolv_conf_empty." + std::to_string(getpid());
    std::ofstream file(resolv_conf);
    ASSERT_TRUE(file.is_open());
    file << "nameserver\n";
    file.close();

    auto ori_path = SwooleG.dns_resolvconf_path;
    auto ori_dns_server = SwooleG.dns_server;
    ON_SCOPE_EXIT {
        SwooleG.dns_resolvconf_path = ori_path;
        SwooleG.dns_server = ori_dns_server;
        unlink(resolv_conf.c_str());
    };

    SwooleG.dns_resolvconf_path = resolv_conf;
    ASSERT_FALSE(swoole_load_resolv_conf());
}

TEST(dns, load_resolv_conf_long_nameserver) {
    std::string resolv_conf = "/tmp/swoole_resolv_conf_long." + std::to_string(getpid());
    const std::string nameserver = "resolver-with-a-long-label.example.test";
    std::ofstream file(resolv_conf);
    ASSERT_TRUE(file.is_open());
    file << "nameserver " << nameserver << "\n";
    file.close();

    auto ori_path = SwooleG.dns_resolvconf_path;
    auto ori_dns_server = SwooleG.dns_server;
    ON_SCOPE_EXIT {
        SwooleG.dns_resolvconf_path = ori_path;
        SwooleG.dns_server = ori_dns_server;
        unlink(resolv_conf.c_str());
    };

    SwooleG.dns_resolvconf_path = resolv_conf;
    ASSERT_TRUE(swoole_load_resolv_conf());
    ASSERT_EQ(SwooleG.dns_server.host, nameserver);
}

TEST(dns, server_endpoint) {
    const auto original = swoole_get_dns_server();
    ON_SCOPE_EXIT {
        SwooleG.dns_server = original;
    };

    const struct {
        const char *input;
        DnsServer expected;
    } cases[] = {
        {"127.0.0.1", {"127.0.0.1", SW_DNS_SERVER_PORT}},
        {"resolver-with-a-long-label.example.test:5353", {"resolver-with-a-long-label.example.test", 5353}},
        {"127.0.0.1:65536", {"127.0.0.1", SW_DNS_SERVER_PORT}},
        {"127.0.0.1:53extra", {"127.0.0.1", SW_DNS_SERVER_PORT}},
        {"2001:db8:1234:5678:90ab:cdef:1234:5678", {"2001:db8:1234:5678:90ab:cdef:1234:5678", SW_DNS_SERVER_PORT}},
        {"[::1]", {"::1", SW_DNS_SERVER_PORT}},
        {"[::1]:5353", {"::1", 5353}},
    };
    for (const auto &test : cases) {
        SCOPED_TRACE(test.input);
        swoole_set_dns_server(test.input);
        const auto server = swoole_get_dns_server();
        EXPECT_EQ(server.host, test.expected.host);
        EXPECT_EQ(server.port, test.expected.port);
    }
}

TEST(dns, ipv6_server_lookup) {
    const auto original = swoole_get_dns_server();
    ON_SCOPE_EXIT {
        SwooleG.dns_server = original;
    };

    test::coroutine::run([](void *) {
        auto server = std::make_shared<Socket>(SW_SOCK_UDP6);
        if (!server->bind("::1", 0)) {
            GTEST_SKIP() << "IPv6 loopback is unavailable";
        }
        ASSERT_TRUE(server->getsockname());
        server->set_timeout(0.5);
        swoole_set_dns_server("[::1]:" + std::to_string(server->get_port()));

        const auto reply = [server](void *) {
            char packet[512];
            sockaddr_in6 peer{};
            socklen_t peer_len = sizeof(peer);
            // Keep the header and the question for resolver.test, dropping any additional records.
            constexpr size_t question_end = 12 +
                                            sizeof("\x08"
                                                   "resolver"
                                                   "\x04"
                                                   "test") +
                                            4;
            ASSERT_GE(server->recvfrom(packet, sizeof(packet), reinterpret_cast<sockaddr *>(&peer), &peer_len),
                      static_cast<ssize_t>(question_end));
            packet[2] = static_cast<char>(0x81);
            packet[3] = static_cast<char>(0x80);
            packet[7] = 1;
            packet[11] = 0;
            const unsigned char answer[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 10};
            memcpy(packet + question_end, answer, sizeof(answer));
            ASSERT_EQ(server->sendto("::1", ntohs(peer.sin6_port), packet, question_end + sizeof(answer)),
                      question_end + sizeof(answer));
        };

        const std::vector<std::string> expected{"192.0.2.10"};
        for (const char *domain : {"resolver.test", "resolver.test."}) {
            Coroutine::create(reply);
            ASSERT_EQ(swoole::coroutine::dns_lookup_impl_with_socket(domain, AF_INET, 1), expected);
        }
#if defined(SW_USE_CARES) && ARES_VERSION >= 0x010b00
        Coroutine::create(reply);
        EXPECT_EQ(swoole::coroutine::dns_lookup_impl_with_cares("resolver.test", AF_INET, 1), expected);
#endif
    });
}

#if defined(SW_USE_CARES) && ARES_VERSION >= 0x010b00
TEST(dns, cares_cancel_releases_sockets_before_next_lookup) {
    const auto original = SwooleG.dns_server;
    ON_SCOPE_EXIT {
        SwooleG.dns_server = original;
    };

    test::coroutine::run([](void *) {
        // A bound but silent resolver keeps the query pending without relying on an external DNS server.
        Socket server(SW_SOCK_UDP);
        ASSERT_TRUE(server.bind("127.0.0.1", 0));
        ASSERT_TRUE(server.getsockname());
        swoole_set_dns_server("127.0.0.1:" + std::to_string(server.get_port()));
        const auto before = sw_reactor()->get_event_num();
        const auto cid = Coroutine::create([](void *) {
            auto result = swoole::coroutine::dns_lookup_impl_with_cares("pending.test.", AF_INET, 1);
            EXPECT_TRUE(result.empty());
            EXPECT_EQ(swoole_get_last_error(), SW_ERROR_CO_CANCELED);
        });
        auto *lookup = Coroutine::get_by_cid(cid);
        ASSERT_NE(lookup, nullptr);
        EXPECT_GT(sw_reactor()->get_event_num(), before);
        ASSERT_TRUE(lookup->cancel());
        EXPECT_EQ(sw_reactor()->get_event_num(), before);

        auto result = swoole::coroutine::dns_lookup_impl_with_cares("127.0.0.1", AF_INET, 1);
        EXPECT_EQ(result, (std::vector<std::string>{"127.0.0.1"}));
        EXPECT_EQ(sw_reactor()->get_event_num(), before);
    });
}

TEST(dns, cares_delivers_success_after_retry) {
    const auto original_server = swoole_get_dns_server();
    const auto original_tries = SwooleG.dns_tries;
    ON_SCOPE_EXIT {
        SwooleG.dns_server = original_server;
        SwooleG.dns_tries = original_tries;
    };
    SwooleG.dns_tries = 2;

    test::coroutine::run([](void *) {
        Socket server(SW_SOCK_UDP);
        ASSERT_TRUE(server.bind("127.0.0.1", 0));
        ASSERT_TRUE(server.getsockname());
        server.set_timeout(1);
        swoole_set_dns_server("127.0.0.1:" + std::to_string(server.get_port()));

        auto result = std::make_shared<swoole::coroutine::ChannelImpl<std::vector<std::string>>>(1);
        const auto cid = Coroutine::create([result](void *) {
            // Disable the outer coroutine deadline so c-ares can retry on its own timeout.
            result->push(swoole::coroutine::dns_lookup_impl_with_cares("resolver.test.", AF_INET, 0));
        });
        ON_SCOPE_EXIT {
            if (auto *lookup = Coroutine::get_by_cid(cid)) {
                lookup->cancel();
            }
        };

        char packet[512];
        sockaddr_in peer{};
        socklen_t peer_len = sizeof(peer);
        constexpr size_t question_end = 12 + sizeof("\x08resolver\x04test") + 4;
        ASSERT_GE(server.recvfrom(packet, sizeof(packet), reinterpret_cast<sockaddr *>(&peer), &peer_len),
                  static_cast<ssize_t>(question_end));
        packet[0] ^= 1;
        packet[2] = static_cast<char>(0x81);
        packet[3] = static_cast<char>(0x80);
        packet[11] = 0;

        // Wake the resolver with an unrelated reply so it processes its timeout before sending the next query.
        server.set_timeout(0.35);
        char retry[512];
        ssize_t received = -1;
        for (int i = 0; i < 8 && received < 0; i++) {
            ASSERT_EQ(server.sendto("127.0.0.1", ntohs(peer.sin_port), packet, question_end), question_end);
            received = server.recvfrom(retry, sizeof(retry), reinterpret_cast<sockaddr *>(&peer), &peer_len);
        }
        ASSERT_GE(received, static_cast<ssize_t>(question_end));

        retry[2] = static_cast<char>(0x81);
        retry[3] = static_cast<char>(0x80);
        retry[7] = 1;
        retry[11] = 0;
        const unsigned char answer[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 10};
        memcpy(retry + question_end, answer, sizeof(answer));
        ASSERT_EQ(server.sendto("127.0.0.1", ntohs(peer.sin_port), retry, question_end + sizeof(answer)),
                  question_end + sizeof(answer));

        std::vector<std::string> addresses;
        ASSERT_TRUE(result->pop(&addresses, 1));
        EXPECT_EQ(addresses, (std::vector<std::string>{"192.0.2.10"}));
    });
}
#endif

TEST(dns, getaddrinfo_result_limit) {
    GetaddrinfoRequest req("localhost", AF_UNSPEC, SOCK_STREAM, 0, "http");
    ASSERT_EQ(network::getaddrinfo(&req), 0);
    ASSERT_LE(req.count, SW_DNS_HOST_BUFFER_SIZE);
    ASSERT_EQ(req.results.size(), static_cast<size_t>(req.count));
}

TEST(dns, lookup_with_invalid_domain) {
    auto ori_dns_server = SwooleG.dns_server;
    ON_SCOPE_EXIT {
        SwooleG.dns_server = ori_dns_server;
    };

    SwooleG.dns_server.host = "127.0.0.1";
    SwooleG.dns_server.port = get_random_port();

    const std::string label(63, 'a');
    const std::string too_long = label + "." + label + "." + label + "." + std::string(62, 'b');
    const std::string invalid_domains[] = {
        "", ".", ".test", "example..test", "example.test..", label + "a.com", too_long, too_long + "."};
    for (const auto &domain : invalid_domains) {
        SCOPED_TRACE(domain);
        auto result = swoole::coroutine::dns_lookup_impl_with_socket(domain.c_str(), AF_INET, 1);
        EXPECT_TRUE(result.empty());
        EXPECT_EQ(swoole_get_last_error(), SW_ERROR_DNSLOOKUP_RESOLVE_FAILED);
    }
}

TEST(dns, lookup_with_malformed_response) {
    auto ori_dns_server = SwooleG.dns_server;
    int port = get_random_port();
    std::atomic<bool> server_error{false};
    std::mutex m;
    m.lock();

    std::thread server_thread([&]() {
        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) {
            server_error = true;
            m.unlock();
            return;
        }

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
            server_error = true;
            m.unlock();
            close(fd);
            return;
        }
        m.unlock();

        char buf[512];
        sockaddr_in client_addr{};
        socklen_t client_addr_len = sizeof(client_addr);
        ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0, reinterpret_cast<sockaddr *>(&client_addr), &client_addr_len);
        if (n > 0) {
            const char malformed_response[2] = {};
            ::sendto(fd,
                     malformed_response,
                     sizeof(malformed_response),
                     0,
                     reinterpret_cast<sockaddr *>(&client_addr),
                     client_addr_len);
        }
        close(fd);
    });

    ON_SCOPE_EXIT {
        SwooleG.dns_server = ori_dns_server;
        server_thread.join();
    };

    m.lock();
    m.unlock();
    ASSERT_FALSE(server_error);

    SwooleG.dns_server.host = "127.0.0.1";
    SwooleG.dns_server.port = port;

    test::coroutine::run([](void *) {
        auto result = swoole::coroutine::dns_lookup_impl_with_socket("example.com", AF_INET, 1);
        ASSERT_TRUE(result.empty());
        ASSERT_EQ(swoole_get_last_error(), SW_ERROR_DNSLOOKUP_RESOLVE_FAILED);
    });
}

TEST(dns, gethosts) {
    using swoole::coroutine::get_ip_by_hosts;
    auto file = make_tmpfile();
    ASSERT_TRUE(file.ready());
    const auto original_path = SwooleG.dns_hosts_path;
    ON_SCOPE_EXIT {
        swoole_set_hosts_path(original_path);
        File::remove(file.get_path());
    };

    const std::string hosts = "\n"
                              "127.0.0.1\n"
                              "127.0.0.1 localhost\n"
                              "  # 192.0.2.1 hidden\n"
                              "  192.0.2.2 alpha\tbeta # ignored gamma\r\n"
                              "2001:db8::1 gamma delta#note\n"
                              "192.0.2.3 alpha\n";
    ASSERT_EQ(file.write_all(hosts.data(), hosts.size()), hosts.size());
    ASSERT_TRUE(file.close());
    swoole_set_hosts_path(file.get_path());

    EXPECT_EQ(get_ip_by_hosts("localhost"), "127.0.0.1");
    EXPECT_EQ(get_ip_by_hosts("alpha"), "192.0.2.2");
    EXPECT_EQ(get_ip_by_hosts("beta"), "192.0.2.2");
    EXPECT_EQ(get_ip_by_hosts("gamma"), "2001:db8::1");
    EXPECT_EQ(get_ip_by_hosts("delta"), "2001:db8::1");
    EXPECT_TRUE(get_ip_by_hosts("hidden").empty());
    EXPECT_TRUE(get_ip_by_hosts("ignored").empty());
    EXPECT_TRUE(get_ip_by_hosts("note").empty());
    EXPECT_TRUE(get_ip_by_hosts("non.exist.com").empty());
}

void name_resolver_test_fn_1() {
    NameResolver::Context ctx{};
    ctx.type = AF_INET;
    ctx.timeout = 1;
    ASSERT_EQ("127.0.0.1", swoole_name_resolver_lookup("localhost", &ctx));
}

void name_resolver_test_fn_2() {
    NameResolver::Context ctx;
    std::string domain = "non.exist.com";
    NameResolver nr{[](const std::string &domain, NameResolver::Context *ctx, void *) -> std::string {
                        if (domain == "name1") {
                            return "127.0.0.2";
                        } else if (domain == "www.baidu.com") {
                            ctx->final_ = true;
                            return "";
                        }
                        return "";
                    },
                    nullptr,
                    NameResolver::TYPE_USER};

    swoole_name_resolver_add(nr);

    ctx = {AF_INET};
    ASSERT_EQ("127.0.0.2", swoole_name_resolver_lookup("name1", &ctx));

    ctx = {AF_INET};
    ASSERT_EQ("", swoole_name_resolver_lookup("www.baidu.com", &ctx));

    ctx = {AF_INET};
    ASSERT_EQ("127.0.0.1", swoole_name_resolver_lookup("localhost", &ctx));

    swoole_name_resolver_each([](const std::list<NameResolver>::iterator &iter) -> swTraverseOperation {
        if (iter->type == NameResolver::TYPE_USER) {
            return SW_TRAVERSE_REMOVE;
        } else {
            return SW_TRAVERSE_KEEP;
        }
    });

    ctx = {AF_INET};
    auto ip = swoole_name_resolver_lookup("www.baidu.com", &ctx);
    ASSERT_TRUE(swoole::network::Address::verify_ip(AF_INET, ip));
}

TEST(dns, name_resolve_1) {
    name_resolver_test_fn_1();
    test::coroutine::run([](void *arg) { name_resolver_test_fn_1(); });
}

TEST(dns, name_resolve_2) {
    name_resolver_test_fn_2();
    test::coroutine::run([](void *arg) { name_resolver_test_fn_2(); });
}

TEST(dns, name_resolve_remove_releases_owner_after_traversal) {
    struct State {
        int callbacks = 0;
        int released = 0;
        int callbacks_at_release = -1;
    } state;

    {
        NameResolver first;
        first.type = NameResolver::TYPE_USER;
        first.private_data = &state;
        first.owner = std::shared_ptr<void>(new int(0), [&state](void *ptr) {
            state.released++;
            state.callbacks_at_release = state.callbacks;
            // Releasing a resolver must not disturb the traversal that removes another one.
            swoole_name_resolver_each([&state](const std::list<NameResolver>::iterator &iter) -> swTraverseOperation {
                return iter->private_data == &state ? SW_TRAVERSE_REMOVE : SW_TRAVERSE_KEEP;
            });
            delete static_cast<int *>(ptr);
        });
        swoole_name_resolver_add(first);
    }
    {
        NameResolver second;
        second.type = NameResolver::TYPE_USER;
        second.private_data = &state;
        second.owner = std::shared_ptr<void>(new int(0), [&state](void *ptr) {
            state.released++;
            delete static_cast<int *>(ptr);
        });
        swoole_name_resolver_add(second);
    }

    swoole_name_resolver_each([&state](const std::list<NameResolver>::iterator &iter) -> swTraverseOperation {
        if (iter->private_data != &state) {
            return SW_TRAVERSE_KEEP;
        }
        state.callbacks++;
        return SW_TRAVERSE_REMOVE;
    });

    bool leftover = false;
    for (const auto &resolver : SwooleTG.name_resolvers) {
        leftover = leftover || resolver.private_data == &state;
    }
    ASSERT_FALSE(leftover);
    ASSERT_EQ(state.callbacks, 2);
    ASSERT_EQ(state.released, 2);
    // The owner is released after the traversal, never while the loop still holds an iterator.
    ASSERT_EQ(state.callbacks_at_release, 2);
}

TEST(dns, name_resolve_fail) {
    NameResolver::Context ctx;
    ctx = {AF_INET};
    auto ip = swoole_name_resolver_lookup("www.baidu.com-not-exists", &ctx);
    ASSERT_TRUE(ip.empty());
    ASSERT_ERREQ(SW_ERROR_DNSLOOKUP_RESOLVE_FAILED);
}
