#include "test_core.h"
#include "swoole_server.h"

using namespace swoole;

// create_worker() allocates a Mutex for every worker kind; destroy() must release all of them.
TEST(server, destroy_releases_task_and_user_worker_locks) {
    Server serv(Server::MODE_BASE);
    serv.worker_num = 1;
    serv.task_worker_num = 2;
    Worker user_worker{};
    ASSERT_EQ(serv.add_worker(&user_worker), 0);
    ASSERT_NE(serv.add_port(SW_SOCK_TCP, TEST_HOST, 0), nullptr);
    ASSERT_EQ(serv.create(), SW_OK);
    // The manager normally does this at start(); no process is forked here.
    ASSERT_TRUE(serv.create_user_workers());

    ProcessPool *pool = serv.get_task_worker_pool();
    ASSERT_NE(pool->workers[0].lock, nullptr);
    ASSERT_NE(pool->workers[1].lock, nullptr);
    ASSERT_NE(user_worker.lock, nullptr);

    // destroy() frees the task pool after onShutdown, so inspect the task workers from there.
    bool task_locks_released = false;
    serv.onShutdown = [&](Server *s) {
        ProcessPool *p = s->get_task_worker_pool();
        task_locks_released = p->workers[0].lock == nullptr && p->workers[1].lock == nullptr;
    };
    serv.destroy();
    ASSERT_TRUE(task_locks_released);
    ASSERT_EQ(user_worker.lock, nullptr);
}
