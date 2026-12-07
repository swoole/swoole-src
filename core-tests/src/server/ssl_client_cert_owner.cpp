#include "test_core.h"
#include "swoole_server.h"

using swoole::Connection;
using swoole::Server;
using swoole::Worker;

TEST(ssl_client_cert_owner, resolves_live_worker_or_nothing) {
    Server server(Server::MODE_PROCESS);
    server.worker_num = 2;
    ASSERT_NE(server.add_port(SW_SOCK_TCP, TEST_HOST, 0), nullptr);
    ASSERT_EQ(server.create(), SW_OK);
    // start() publishes the shared worker array to the pool; the lookup only needs the array.
    server.get_event_worker_pool()->workers = server.workers;
    Worker *first = server.get_worker(0);
    Worker *second = server.get_worker(1);
    first->pid = 1001;
    second->pid = 1002;

    Connection conn{};
    EXPECT_EQ(server.get_ssl_client_cert_owner(&conn), nullptr);

    swoole::String certificate(SW_STRL("cert"));
    conn.ssl_client_cert = &certificate;
    conn.ssl_client_cert_pid = second->pid;
    EXPECT_EQ(server.get_ssl_client_cert_owner(&conn), second);

    // A worker that exited took its heap with it; nothing is left to route the close to.
    conn.ssl_client_cert_pid = 4242;
    EXPECT_EQ(server.get_ssl_client_cert_owner(&conn), nullptr);
    conn.ssl_client_cert = nullptr;
}
