#include "test_core.h"
#include "swoole_server.h"

using namespace swoole;

// create_worker() allocates a Mutex per task worker that destroy() must release; user workers never take one.
TEST(server, destroy_releases_task_worker_locks_and_user_workers_take_none) {
    Server serv(Server::MODE_BASE);
    serv.worker_num = 1;
    serv.task_worker_num = 2;
    Worker user_worker{};
    ASSERT_EQ(serv.add_worker(&user_worker), 0);
    ASSERT_NE(serv.add_port(SW_SOCK_TCP, TEST_HOST, 0), nullptr);
    ASSERT_EQ(serv.create(), SW_OK);
    // The manager normally does this at start(); no process is forked here.
    ASSERT_TRUE(serv.create_user_workers());

    Worker *task_workers = serv.get_task_worker_pool()->workers;
    ASSERT_NE(task_workers[0].lock, nullptr);
    ASSERT_NE(task_workers[1].lock, nullptr);
    // The user Worker is owned by the caller's Process object, so the server allocates nothing it would have to free.
    ASSERT_EQ(user_worker.lock, nullptr);

    serv.destroy();
    // The task worker array lives in the global memory pool, whose free() never unmaps, so the slots stay readable.
    ASSERT_EQ(task_workers[0].lock, nullptr);
    ASSERT_EQ(task_workers[1].lock, nullptr);
}
