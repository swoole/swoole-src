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

using swoole::network::Address;

TEST(address, basic) {
    Address address{};
    ASSERT_TRUE(address.empty());
    ASSERT_TRUE(address.assign(SW_SOCK_TCP, TEST_DOMAIN_BAIDU, 80, true));
    address.set_port(443);
    ASSERT_EQ(address.get_port(), 443);

    ASSERT_TRUE(address.assign(SW_SOCK_TCP6, TEST_HTTP_DOMAIN, 80, true));
    address.set_port(9501);
    ASSERT_EQ(address.get_port(), 9501);
}

TEST(address, dns_fail) {
    Address address{};
    ASSERT_FALSE(address.assign(SW_SOCK_TCP, TEST_DOMAIN_BAIDU "not-exists", 80, true));
    ASSERT_ERREQ(SW_ERROR_DNSLOOKUP_RESOLVE_FAILED);
}

TEST(address, path_to_long) {
    Address address{};
    swoole::String path;
    path.repeat("HELLO", 5, 128);
    ASSERT_FALSE(address.assign(SW_SOCK_UNIX_DGRAM, path.to_std_string()));
    ASSERT_ERREQ(SW_ERROR_NAME_TOO_LONG);
}

TEST(address, bad_type) {
    Address address{};
    ASSERT_FALSE(address.assign((swSocketType) (SW_SOCK_RAW6 + 9), TEST_DOMAIN_BAIDU));
    ASSERT_ERREQ(SW_ERROR_BAD_SOCKET_TYPE);
}

TEST(address, type_str) {
    ASSERT_STREQ(Address::type_str(SW_SOCK_TCP), "IPv4");
    ASSERT_STREQ(Address::type_str(SW_SOCK_UNIX_STREAM), "UnixSocket");
    ASSERT_STREQ(Address::type_str(SW_SOCK_TCP6), "IPv6");
    ASSERT_STREQ(Address::type_str((swSocketType) (SW_SOCK_RAW6 + 9)), "Unknown");
}

TEST(address, is_loopback_addr) {
    Address address{};
    ASSERT_TRUE(address.assign(SW_SOCK_TCP, TEST_DOMAIN_BAIDU, 80, true));
    ASSERT_FALSE(address.is_loopback_addr());

    ASSERT_TRUE(address.assign(SW_SOCK_TCP, TEST_HOST, 80, true));
    ASSERT_TRUE(address.is_loopback_addr());

    ASSERT_TRUE(address.assign(SW_SOCK_TCP6, "::1", 80, true));
    ASSERT_TRUE(address.is_loopback_addr());

    ASSERT_TRUE(address.assign(SW_SOCK_TCP6, TEST_HTTP_DOMAIN, 443, true));
    ASSERT_FALSE(address.is_loopback_addr());

    ASSERT_TRUE(address.assign(SW_SOCK_UNIX_DGRAM, TEST_LOG_FILE));
    ASSERT_FALSE(address.is_loopback_addr());
}

TEST(address, ipv4_addr) {
    auto sock = swoole::make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    Address addr;

    ASSERT_TRUE(addr.assign("tcp://127.0.0.1:12345"));
    ASSERT_EQ(sock->connect(addr), SW_ERR);
    ASSERT_EQ(errno, ECONNREFUSED);

    ASSERT_TRUE(addr.assign("tcp://localhost:12345"));
    ASSERT_EQ(sock->connect(addr), SW_ERR);
    ASSERT_EQ(errno, ECONNREFUSED);

    sock->free();
}

TEST(address, ipv6_addr) {
    auto sock = swoole::make_socket(SW_SOCK_TCP6, SW_FD_STREAM, 0);
    Address addr;

    ASSERT_TRUE(addr.assign("tcp://[::1]:12345"));
    ASSERT_EQ(sock->connect(addr), SW_ERR);
    ASSERT_EQ(errno, ECONNREFUSED);

    ASSERT_TRUE(addr.assign("tcp://[ip6-localhost]:12345"));
    ASSERT_EQ(sock->connect(addr), SW_ERR);
    ASSERT_EQ(errno, ECONNREFUSED);

    sock->free();
}

TEST(address, unix_addr) {
    auto sock = swoole::make_socket(SW_SOCK_UNIX_STREAM, SW_FD_STREAM, 0);
    Address addr;
    ASSERT_TRUE(addr.assign("unix:///tmp/swoole-not-exists.sock"));
    ASSERT_EQ(sock->connect(addr), SW_ERR);
    ASSERT_EQ(errno, ENOENT);
    sock->free();
}

TEST(address, bad_addr) {
    Address addr;
    ASSERT_FALSE(addr.assign("test://[::1]:12345"));
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_BAD_HOST_ADDR);

    uchar buf[16];
    ASSERT_EQ(Address::addr_str(AF_INET6 + 9, buf), nullptr);
    ASSERT_EQ(errno, EAFNOSUPPORT);
}

TEST(address, bad_port) {
    Address addr;
    ASSERT_FALSE(addr.assign("tcp://[::1]:92345"));
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_BAD_PORT);
}

TEST(address, loopback_addr) {
    Address addr1;
    addr1.assign(SW_SOCK_TCP, "127.0.0.1", 0);
    ASSERT_TRUE(addr1.is_loopback_addr());

    Address addr2;
    addr2.assign(SW_SOCK_TCP6, "::1", 0);
    ASSERT_TRUE(addr1.is_loopback_addr());

    Address addr3;
    addr3.assign(SW_SOCK_TCP, "192.168.1.2", 0);
    ASSERT_FALSE(addr3.is_loopback_addr());

    Address addr4;
    addr4.assign(SW_SOCK_TCP6, "192::66::88", 0);
    ASSERT_FALSE(addr4.is_loopback_addr());
}

TEST(address, unix_path_accessors_preserve_storage_and_bound_length) {
    Address address{};
    memset(&address.addr, 0xa5, sizeof(address.addr));
    const std::string path = "/tmp/swoole-unix-path";
    ASSERT_TRUE(address.assign(SW_SOCK_UNIX_STREAM, path, 0, false));
    EXPECT_EQ(address.get_unix_path(), address.addr.un.sun_path);
    EXPECT_EQ(address.get_addr(), address.get_unix_path());
    EXPECT_EQ(address.get_unix_path_length(), path.size());
    for (int terminator : {0, 1}) {
        address.len = offsetof(sockaddr_un, sun_path) + path.size() + terminator;
        EXPECT_EQ(address.get_unix_path_length(), path.size());
    }
    // Even if sockaddr reports more bytes, never read beyond the path's capacity.
    memset(address.addr.un.sun_path, 'x', sizeof(address.addr.un.sun_path));
    address.len = sizeof(sockaddr_un) + 1;
    EXPECT_EQ(address.get_unix_path_length(), sizeof(address.addr.un.sun_path));
}

TEST(address, unix_path_length_preserves_abstract_bytes_and_detects_unnamed_peers) {
    Address address{};
    address.type = SW_SOCK_UNIX_DGRAM;
    constexpr char name[] = "\0swoole\0abstract";
    memcpy(address.addr.un.sun_path, name, sizeof(name) - 1);
    address.len = offsetof(sockaddr_un, sun_path) + sizeof(name) - 1;
    EXPECT_EQ(address.get_unix_path_length(), sizeof(name) - 1);
    EXPECT_EQ(memcmp(address.get_unix_path(), name, sizeof(name) - 1), 0);

    // An unnamed peer has no declared path bytes, regardless of stale union contents.
    for (socklen_t length : {socklen_t{0}, static_cast<socklen_t>(offsetof(sockaddr_un, sun_path))}) {
        address.len = length;
        EXPECT_EQ(address.get_unix_path_length(), 0u);
    }
}
