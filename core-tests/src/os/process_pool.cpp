#include "test_core.h"
#include "swoole_process_pool.h"
#include "swoole_timer.h"

#include <csignal>

#ifdef __MACH__
#define sysv_signal signal
#endif

#include "swoole_signal.h"
#include <sys/ipc.h>
#include <sys/msg.h>
#include <string>
#include <vector>
using namespace swoole;

constexpr int magic_number = 99900011;
static ProcessPool *current_pool = nullptr;
static Worker *current_worker = nullptr;

static void test_func(ProcessPool &pool) {
    EventData data{};
    size_t size = swoole_system_random(1024, SW_MIN(4096, (int) sizeof(data.data)));
    String rmem(size);
    ASSERT_TRUE(rmem.append_random_bytes(size));

    data.info.len = size;
    memcpy(data.data, rmem.value(), size);

    DEBUG() << "dispatch: " << size << " bytes\n";

    int worker_id = -1;
    ASSERT_EQ(pool.dispatch_sync(&data, &worker_id), SW_OK);

    pool.get_worker(0)->init();
    pool.running = true;
    pool.ptr = &rmem;
    if (pool.onWorkerStart) {
        pool.onWorkerStart(&pool, pool.get_worker(0));
    }
    pool.main_loop(&pool, pool.get_worker(0));
    pool.destroy();
}

static void test_func_task_protocol(ProcessPool &pool) {
    pool.set_protocol(SW_PROTOCOL_TASK);
    pool.onTask = [](ProcessPool *pool, Worker *worker, EventData *task) -> int {
        pool->running = false;
        auto *_data = (String *) pool->ptr;
        usleep(10000);
        EXPECT_MEMEQ(_data->str, task->data, task->len());
        return 0;
    };
    test_func(pool);
}

static void test_func_message_protocol(ProcessPool &pool) {
    pool.set_protocol(SW_PROTOCOL_MESSAGE);
    pool.onMessage = [](ProcessPool *pool, RecvData *rdata) {
        pool->running = false;
        String *_data = static_cast<String *>(pool->ptr);
        usleep(10000);

        DEBUG() << "received: " << rdata->info.len << " bytes\n";
        EXPECT_MEMEQ(_data->str, rdata->data, rdata->info.len);
    };
    test_func(pool);
}

static void test_func_stream_protocol(ProcessPool &pool) {
    pool.set_protocol(SW_PROTOCOL_STREAM);
    pool.onMessage = [](ProcessPool *pool, RecvData *rdata) {
        pool->running = false;
        String *_data = (String *) pool->ptr;
        EventData *msg = (EventData *) rdata->data;
        usleep(10000);

        DEBUG() << "received: " << rdata->info.len << " bytes\n";
        EXPECT_MEMEQ(_data->str, msg->data, msg->len());
    };
    test_func(pool);
}

TEST(process_pool, tcp) {
    ProcessPool pool{};
    int svr_port = TEST_PORT + __LINE__;
    ASSERT_EQ(pool.create(1, 0, SW_IPC_SOCKET), SW_OK);
    ASSERT_EQ(pool.listen(TEST_HOST, svr_port, 128), SW_OK);

    test_func_task_protocol(pool);
}

TEST(process_pool, unix_sock) {
    ProcessPool pool{};
    signal(SIGPIPE, SIG_IGN);
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);
    ASSERT_EQ(pool.listen(TEST_HOST, TEST_PORT, 128), SW_ERR);
    ASSERT_ERREQ(SW_ERROR_OPERATION_NOT_SUPPORT);
    ASSERT_EQ(pool.listen(TEST_SOCK_FILE, 128), SW_ERR);
    ASSERT_ERREQ(SW_ERROR_OPERATION_NOT_SUPPORT);

    test_func_task_protocol(pool);
}

TEST(process_pool, failed_unix_listen_can_retry) {
    std::string socket_file = "/tmp/swoole-process-pool-listen-" + std::to_string(getpid()) + ".sock";
    unlink(socket_file.c_str());
    ON_SCOPE_EXIT {
        unlink(socket_file.c_str());
    };

    int file_fd = open(socket_file.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
    ASSERT_GE(file_fd, 0);
    ASSERT_EQ(close(file_fd), 0);

    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_SOCKET), SW_OK);
    ASSERT_EQ(pool.listen(socket_file.c_str(), 128), SW_ERR);
    ASSERT_EQ(pool.stream_info_->socket_address, nullptr);
    ASSERT_EQ(pool.stream_info_->socket, nullptr);
    ASSERT_EQ(access(socket_file.c_str(), F_OK), 0);

    ASSERT_EQ(unlink(socket_file.c_str()), 0);
    ASSERT_EQ(pool.listen(socket_file.c_str(), 128), SW_OK);
    pool.destroy();
    ASSERT_EQ(access(socket_file.c_str(), F_OK), -1);
}

TEST(process_pool, listen_only_once) {
    ProcessPool pool{};
    int svr_port = TEST_PORT + __LINE__;
    ASSERT_EQ(pool.create(1, 0, SW_IPC_SOCKET), SW_OK);
    ASSERT_EQ(pool.listen(TEST_HOST, svr_port, 128), SW_OK);

    auto *listening = pool.stream_info_->socket;
    auto *listening_address = pool.stream_info_->socket_address;
    ASSERT_EQ(pool.listen(TEST_HOST, svr_port + 1, 128), SW_ERR);
    ASSERT_ERREQ(SW_ERROR_WRONG_OPERATION);
    ASSERT_EQ(pool.stream_info_->socket, listening);
    ASSERT_EQ(pool.stream_info_->socket_address, listening_address);
    ASSERT_EQ(pool.stream_info_->socket_port, svr_port);

    pool.destroy();
}

TEST(process_pool, tcp_listener_destroy_does_not_unlink_address) {
    auto status = test::spawn_exec_and_wait([]() {
        char temp_dir[] = "/tmp/swoole-process-pool-destroy-XXXXXX";
        if (mkdtemp(temp_dir) == nullptr || chdir(temp_dir) < 0) {
            exit(1);
        }

        int file_fd = open(TEST_HOST, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (file_fd < 0 || close(file_fd) < 0) {
            exit(2);
        }

        ProcessPool pool{};
        if (pool.create(1, 0, SW_IPC_SOCKET) != SW_OK || pool.listen(TEST_HOST, TEST_PORT + __LINE__, 128) != SW_OK) {
            exit(3);
        }
        pool.destroy();

        bool address_file_exists = access(TEST_HOST, F_OK) == 0;
        unlink(TEST_HOST);
        chdir("/");
        rmdir(temp_dir);
        exit(address_file_exists ? 0 : 4);
    });
    ASSERT_TRUE(WIFEXITED(status));
    ASSERT_EQ(WEXITSTATUS(status), 0);
}

TEST(process_pool, kill_all_workers_before_start) {
    // Unspawned worker slots hold pid 0. Without the guard in kill_all_workers() this becomes
    // kill(0, SIGTERM) and signals the whole process group, so the child moves into its own group
    // first and the parent checks it exited normally rather than dying from the signal.
    auto status = test::spawn_exec_and_wait([]() {
        if (setpgid(0, 0) < 0) {
            exit(1);
        }
        ProcessPool pool{};
        if (pool.create(2) != SW_OK) {
            exit(1);
        }
        pool.kill_all_workers(SIGTERM);
        pool.destroy();
    });
    ASSERT_TRUE(WIFEXITED(status));
    ASSERT_EQ(WEXITSTATUS(status), 0);
}

TEST(process_pool, push_message_too_large) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);

    EventData msg{};
    std::string payload(sizeof(msg.data) + 1, 'A');
    ASSERT_EQ(pool.push_message(SW_WORKER_MESSAGE_STOP, payload.data(), payload.length()), SW_ERR);
    ASSERT_ERREQ(SW_ERROR_INVALID_PARAMS);

    pool.destroy();
}

TEST(process_pool, task_protocol_rejects_malformed_packets) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);
    pool.set_protocol(SW_PROTOCOL_TASK);
    pool.get_worker(0)->init();
    pool.running = true;
    size_t dispatched = 0;
    pool.ptr = &dispatched;
    pool.onTask = [](ProcessPool *pool, Worker *worker, EventData *task) -> int {
        (*static_cast<size_t *>(pool->ptr))++;
        if (task->info.len == 1 && task->data[0] == 'x') {
            pool->running = false;
        }
        return SW_OK;
    };

    EventData task{};
    task.info.len = UINT32_MAX;
    ASSERT_EQ(pool.get_worker(0)->send_pipe_message(&task, sizeof(task.info) - 1, SW_PIPE_MASTER),
              sizeof(task.info) - 1);

    task.info.len = 5000;
    ASSERT_EQ(pool.get_worker(0)->send_pipe_message(&task, 100, SW_PIPE_MASTER), 100);

    task.info.ext_flags = SW_TASK_TMPFILE;
    task.info.len = 1;
    task.data[0] = 't';
    ASSERT_EQ(pool.get_worker(0)->send_pipe_message(&task, sizeof(task.info) + 1, SW_PIPE_MASTER),
              sizeof(task.info) + 1);

    task.info.ext_flags = 0;
    task.info.len = sizeof(task.data);
    ASSERT_EQ(pool.get_worker(0)->send_pipe_message(&task, sizeof(task), SW_PIPE_MASTER), sizeof(task));

    task.info.len = 1;
    task.data[0] = 'x';
    ASSERT_EQ(pool.get_worker(0)->send_pipe_message(&task, sizeof(task.info) + 1, SW_PIPE_MASTER),
              sizeof(task.info) + 1);

    pool.main_loop(&pool, pool.get_worker(0));

    EXPECT_EQ(dispatched, 2);
    EXPECT_ERREQ(SW_ERROR_PROTOCOL_ERROR);
    pool.destroy();
}

TEST(process_pool, task_protocol_rejects_malformed_socket_packet) {
    signal(SIGPIPE, SIG_IGN);
    const char *socket_file = "/tmp/swoole_process_pool_task.sock";
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_SOCKET), SW_OK);
    ASSERT_EQ(pool.listen(socket_file, 128), SW_OK);
    pool.set_protocol(SW_PROTOCOL_TASK);
    pool.get_worker(0)->init();
    pool.running = true;
    size_t dispatched = 0;
    pool.ptr = &dispatched;
    pool.onTask = [](ProcessPool *pool, Worker *worker, EventData *task) -> int {
        (*static_cast<size_t *>(pool->ptr))++;
        if (task->info.len == 1 && task->data[0] == 'x') {
            pool->running = false;
        }
        return SW_OK;
    };

    bool connected = false;
    ssize_t acknowledgment_received = SW_ERR;
    int acknowledgment = -1;
    swResultCode valid_packet_sent = SW_ERR;
    std::thread sender([&]() {
        swoole_thread_init(false);
        network::SyncClient client(SW_SOCK_UNIX_STREAM);
        connected = client.connect(socket_file, 0);
        EXPECT_TRUE(connected);
        if (connected) {
            client.get_client()->set_timeout(1, SW_TIMEOUT_READ);
            EventData invalid_task{};
            invalid_task.info.len = UINT32_MAX;
            uint32_t packet_length = htonl(sizeof(invalid_task.info) - 1);
            EXPECT_EQ(client.send(reinterpret_cast<char *>(&packet_length), sizeof(packet_length)), sizeof(uint32_t));
            EXPECT_EQ(client.send(reinterpret_cast<char *>(&invalid_task), sizeof(invalid_task.info) - 1),
                      sizeof(DataHead) - 1);
            acknowledgment_received =
                client.recv(reinterpret_cast<char *>(&acknowledgment), sizeof(acknowledgment), MSG_WAITALL);
            client.close();
        }

        EventData valid_task{};
        valid_task.info.len = 1;
        valid_task.data[0] = 'x';
        int worker_id = -1;
        valid_packet_sent = pool.dispatch_sync(&valid_task, &worker_id);
        if (valid_packet_sent != SW_OK) {
            pool.stream_info_->socket->shutdown(SHUT_RDWR);
        }
        swoole_thread_clean(false);
    });

    pool.main_loop(&pool, pool.get_worker(0));
    sender.join();

    EXPECT_EQ(acknowledgment_received, sizeof(int));
    EXPECT_EQ(acknowledgment, 0);
    EXPECT_EQ(valid_packet_sent, SW_OK);
    EXPECT_EQ(dispatched, 1);
    pool.destroy();
}

TEST(process_pool, tcp_raw) {
    constexpr uint32_t size = 2 * 1024 * 1024;
    String data(size);
    ASSERT_TRUE(data.append_random_bytes(size));

    ProcessPool pool{};
    int svr_port = TEST_PORT + __LINE__;
    ASSERT_EQ(pool.create(1, 0, SW_IPC_SOCKET), SW_OK);
    ASSERT_EQ(pool.listen(TEST_HOST, svr_port, 128), SW_OK);
    pool.set_max_packet_size(size);
    pool.set_protocol(SW_PROTOCOL_STREAM);
    pool.running = true;
    pool.ptr = &data;
    pool.onMessage = [](ProcessPool *pool, RecvData *rdata) -> void {
        pool->running = false;
        auto *_data = static_cast<String *>(pool->ptr);
        ASSERT_EQ(rdata->info.len, _data->length);
        EXPECT_MEMEQ(_data->str, rdata->data, rdata->info.len);
    };

    // The sender must run alongside the receive loop because the frame may exceed the available socket buffers.
    swResultCode dispatch_result = SW_ERR;
    std::thread sender([&]() {
        swoole_thread_init(false);
        dispatch_result = pool.dispatch_sync(data.str, data.length);
        if (dispatch_result != SW_OK) {
            // On Linux, shutting the listener down makes the blocked accept() return so the receive loop can exit.
            pool.stream_info_->socket->shutdown(SHUT_RDWR);
        }
        swoole_thread_clean(false);
    });

    pool.get_worker(0)->init();
    pool.main_loop(&pool, pool.get_worker(0));
    sender.join();

    EXPECT_EQ(dispatch_result, SW_OK);
    EXPECT_FALSE(pool.running);
    pool.destroy();
}

#ifdef HAVE_MSGQUEUE
TEST(process_pool, msgqueue) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0x9501, SW_IPC_MSGQUEUE), SW_OK);

    test_func_task_protocol(pool);
}

TEST(process_pool, task_protocol_selects_message_type_on_every_receive) {
    for (bool preemptive : {false, true}) {
        SCOPED_TRACE(preemptive);
        ProcessPool pool{};
        ASSERT_EQ(pool.create(2, IPC_PRIVATE, SW_IPC_MSGQUEUE), SW_OK);
        ON_SCOPE_EXIT {
            pool.destroy();
        };
        pool.set_start_id(0);
        pool.schedule_by_sysvmsg = preemptive;
        pool.get_worker(0)->init();
        pool.running = true;
        std::string received;
        pool.ptr = &received;
        pool.onTask = [](ProcessPool *pool, Worker *, EventData *task) -> int {
            auto &received = *static_cast<std::string *>(pool->ptr);
            received += task->data[0];
            pool->running = received.size() < 2;
            return SW_OK;
        };

        // The third task lets a worker restricted to type 1 finish without blocking.
        EventData task{};
        task.info.len = 1;
        for (int i = 0; i < 3; i++) {
            task.data[0] = 'a' + i;
            int target = i % 2;
            ASSERT_EQ(pool.dispatch(&task, &target), SW_OK);
        }
        pool.main_loop(&pool, pool.get_worker(0));
        EXPECT_EQ(received, preemptive ? "ab" : "ac");
    }
}

TEST(process_pool, msgqueue_2) {
    auto key = 0x9501 + __LINE__;
    auto msg_id_ = msgget(key, IPC_CREAT);
    ASSERT_GE(msg_id_, 0);

    test::spawn_exec_and_wait([key]() {
        ProcessPool pool{};
        swoole_set_isolation("", "nobody", "");
        ASSERT_EQ(pool.create(1, key, SW_IPC_MSGQUEUE), SW_ERR);
        ASSERT_ERREQ(EACCES);
    });
}
#endif

TEST(process_pool, message_protocol) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);

    test_func_message_protocol(pool);
}

TEST(process_pool, message_protocol_with_timer) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);

    pool.set_protocol(SW_PROTOCOL_MESSAGE);

    swoole_signal_set(SIGTERM, [](int) {
        DEBUG() << "received  SIGTERM signal\n";
        current_pool->running = false;
    });

    pool.onWorkerStart = [](ProcessPool *pool, Worker *worker) {
        DEBUG() << "onStart\n";
        current_pool = pool;
        swoole_timer_after(50, [pool](TIMER_PARAMS) {
            DEBUG() << "kill master\n";
            kill(getpid(), SIGTERM);
        });
    };

    pool.onMessage = [](ProcessPool *pool, RecvData *rdata) {
        auto *_data = static_cast<String *>(pool->ptr);
        usleep(10000);

        DEBUG() << "received: " << rdata->info.len << " bytes\n";
        EXPECT_MEMEQ(_data->str, rdata->data, rdata->info.len);
    };

    test_func(pool);
}

TEST(process_pool, stream_protocol) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);

    test_func_stream_protocol(pool);
}

TEST(process_pool, stream_protocol_small_packet) {
    // The one-byte allocation exposes the former QueueNode write under ASAN.
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);
    pool.set_max_packet_size(1);
    pool.set_protocol(SW_PROTOCOL_STREAM);
    pool.get_worker(0)->init();
    pool.running = true;
    pool.onMessage = [](ProcessPool *pool, RecvData *rdata) {
        EXPECT_EQ(rdata->info.len, 1);
        EXPECT_EQ(rdata->data[0], 'x');
        pool->running = false;
    };

    ASSERT_EQ(pool.get_worker(0)->send_pipe_message("x", 1, SW_PIPE_MASTER), 1);
    pool.main_loop(&pool, pool.get_worker(0));
    EXPECT_FALSE(pool.running);
    pool.destroy();
}

#ifdef HAVE_MSGQUEUE
TEST(process_pool, stream_protocol_msgqueue_ignores_package_size) {
    const std::vector<std::string> messages = {std::string(1025, 'a'), std::string(1024, 'b'), "x", ""};
    for (uint32_t limit : {0u, 1u, 1024u, static_cast<uint32_t>(SW_MSGMAX + 1)}) {
        SCOPED_TRACE(limit);
        ProcessPool pool{};
        ASSERT_EQ(pool.create(1, IPC_PRIVATE, SW_IPC_MSGQUEUE), SW_OK);
        pool.set_max_packet_size(limit);
        pool.set_protocol(SW_PROTOCOL_STREAM);
        pool.get_worker(0)->init();
        pool.running = true;
        std::vector<std::string> received;
        pool.ptr = &received;
        pool.onMessage = [](ProcessPool *pool, RecvData *rdata) {
            static_cast<std::vector<std::string> *>(pool->ptr)->emplace_back(rdata->data, rdata->info.len);
            if (rdata->info.len == 0) {
                pool->running = false;
            }
        };

        QueueNode message{};
        for (const auto &data : messages) {
            message.mtype++;
            memcpy(message.mdata, data.data(), data.length());
            ASSERT_TRUE(pool.queue->push(&message, data.length()));
        }
        pool.main_loop(&pool, pool.get_worker(0));

        EXPECT_EQ(received, messages);
        pool.destroy();
    }
}
#endif

TEST(process_pool, stream_protocol_with_msgq) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0x9501, SW_IPC_MSGQUEUE), SW_OK);

    test_func_stream_protocol(pool);
}

TEST(process_pool, shutdown) {
    ProcessPool pool{};
    int *shm_value = (int *) sw_mem_pool()->alloc(sizeof(int));
    ASSERT_EQ(pool.create(1, 0x9501, SW_IPC_MSGQUEUE), SW_OK);

    // init
    pool.set_max_packet_size(8192);
    pool.set_protocol(SW_PROTOCOL_TASK);
    pool.ptr = shm_value;
    pool.onWorkerStart = [](ProcessPool *pool, Worker *worker) {
        int *shm_value = (int *) pool->ptr;
        *shm_value = magic_number;
        usleep(1);
    };

    pool.onTask = [](ProcessPool *pool, Worker *worker, EventData *task) -> int {
        usleep(1000);
        kill(pool->master_pid, SIGTERM);
        return 0;
    };

    pool.onStart = [](ProcessPool *pool) {
        EventData msg{};
        msg.info.len = 128;
        swoole_random_string(msg.data, msg.info.len);
        int worker_id = -1;
        pool->dispatch_sync(&msg, &worker_id);
    };

    current_pool = &pool;
    sysv_signal(SIGTERM, [](int sig) { current_pool->running = false; });

    // start
    ASSERT_EQ(pool.start(), SW_OK);
    // wait
    ASSERT_EQ(pool.wait(), SW_OK);

    pool.destroy();

    ASSERT_EQ(*shm_value, magic_number);

    sysv_signal(SIGTERM, SIG_DFL);
}

TEST(process_pool, shutdown_after_reaped_worker) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1), SW_OK);
    pool.main_loop = nullptr;
    pool.onWorkerStart = [](ProcessPool *, Worker *) { kill(getpid(), SIGKILL); };
    pool.onWorkerError = [](ProcessPool *pool, Worker *, const ExitStatus &) { pool->running = false; };
    pool.onShutdown = [](ProcessPool *pool) { EXPECT_EQ(pool->get_worker(0)->pid, 0); };

    ASSERT_EQ(pool.start(), SW_OK);
    ASSERT_EQ(pool.wait(), SW_OK);
    pool.destroy();
}

TEST(process_pool, shutdown_cancels_timeout) {
    ProcessPool pool{};
    test::counter_init();
    ASSERT_EQ(pool.create(1), SW_OK);
    pool.max_wait_time = 1;
    pool.main_loop = nullptr;
    pool.onWorkerStart = [](ProcessPool *, Worker *worker) {
        swoole_signal_set(SIGTERM, [](int) { sw_worker()->shutdown(); });
        test::counter_set(0, 1);
        while (!worker->is_shutdown()) {
            usleep(1000);
        }
    };
    pool.onStart = [](ProcessPool *pool) {
        swoole_timer_tick(10, [pool](TIMER_PARAMS) {
            if (test::counter_get(0)) {
                swoole_timer_del(tnode);
                pool->shutdown();
            }
        });
    };
    auto watchdog = swoole_timer_after(5000, [&pool](TIMER_PARAMS) {
        test::counter_set(31, 1);
        pool.shutdown();
    });
    ASSERT_EQ(pool.start(), SW_OK);
    EXPECT_EQ(pool.wait(), SW_OK);
    EXPECT_EQ(test::counter_get(31), 0);
    swoole_timer_clear(watchdog);
    // A stale timer would access this pool after destroy(), potentially during the next pool's reload.
    EXPECT_EQ(sw_timer()->count(), 0);
    pool.destroy();
    swoole_timer_free();
    swoole_signal_clear();
}

TEST(process_pool, reload) {
    ProcessPool pool{};
    test::counter_init();
    ASSERT_EQ(pool.create(2), SW_OK);

    // init
    pool.set_max_packet_size(8192);
    pool.max_wait_time = 1;

    pool.onWorkerStart = [](ProcessPool *pool, Worker *worker) {
        test::counter_incr(0);
        test::counter_incr(1 + worker->id);
        current_pool = pool;

        DEBUG() << "onWorkerStart " << worker->id << "\n";

        sysv_signal(SIGTERM, SIG_IGN);
        sysv_signal(SIGRTMIN, [](int) { current_pool->reopen_logger(); });
        sysv_signal(SIGWINCH, [](int) { current_pool->reopen_logger(); });

        while (true) {
            sleep(10000);
        }
    };

    pool.onStart = [](ProcessPool *pool) {
        pool->reopen_logger();
        swoole_timer_after(50, [pool](TIMER_PARAMS) { kill(pool->get_worker(0)->pid, SIGRTMIN); });
        swoole_timer_after(100, [pool](TIMER_PARAMS) { pool->reload(); });
    };

    pool.onBeforeReload = [](ProcessPool *pool) { DEBUG() << "onBeforeReload\n"; };

    pool.onAfterReload = [](ProcessPool *pool) {
        DEBUG() << "onAfterReload\n";
        swoole_timer_after(100, [pool](TIMER_PARAMS) { pool->shutdown(); });
    };

    pid_t other_child_pid = test::spawn_exec([]() {
        usleep(10000);
        exit(123);
    });
    test::counter_set(20, other_child_pid);

    pool.onWorkerError = [](ProcessPool *pool, Worker *worker, const ExitStatus &exit_status) {
        DEBUG() << "onWorkerError " << exit_status.get_pid() << "\n";
        ASSERT_EQ(exit_status.get_signal(), SIGKILL);
        EXPECT_EQ(worker->id, test::counter_get(3));
        test::counter_incr(3);
        for (uint32_t next = worker->id + 1; next < pool->worker_num; next++) {
            EXPECT_EQ(test::counter_get(1 + next), 1);
            int status = 0;
            EXPECT_EQ(waitpid(pool->get_worker(next)->pid, &status, WNOHANG), 0);
        }
    };

    pool.onWorkerMessage = [](ProcessPool *pool, EventData *msg) {
        DEBUG() << "onWorkerMessage: type " << msg->info.type << ", content=" << std::string(msg->data, msg->info.len);
        EXPECT_EQ(msg->info.type, SW_WORKER_MESSAGE_STOP + 1);
        EXPECT_MEMEQ(msg->data, TEST_STR, msg->info.len);
    };

    pool.onWorkerNotFound = [](ProcessPool *pool, const ExitStatus &exit_status) -> int {
        DEBUG() << "onWorkerNotFound " << exit_status.get_pid() << "\n";
        EXPECT_EQ(exit_status.get_pid(), test::counter_get(20));
        EXPECT_EQ(exit_status.get_code(), 123);
        EXPECT_EQ(pool->push_message(SW_WORKER_MESSAGE_STOP + 1, SW_STRL(TEST_STR)), SW_OK);
        return SW_OK;
    };

    current_pool = &pool;
    sysv_signal(SIGTERM, [](int sig) { current_pool->running = false; });
    sysv_signal(SIGIO, [](int sig) { current_pool->read_message = true; });

    ASSERT_EQ(pool.start(), SW_OK);
    ASSERT_EQ(pool.wait(), SW_OK);

    pool.destroy();

    ASSERT_EQ(test::counter_get(0), 4);
    EXPECT_EQ(test::counter_get(3), 2);

    sysv_signal(SIGTERM, SIG_DFL);
}

static void test_async_pool() {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);

    // init
    pool.set_max_packet_size(8192);
    pool.set_protocol(SW_PROTOCOL_TASK);
    pool.async = true;
    test::counter_init();

    pool.onStart = [](ProcessPool *pool) {
        current_pool = pool;
        sysv_signal(SIGTERM, [](int sig) { current_pool->running = false; });
    };

    pool.onWorkerStart = [](ProcessPool *pool, Worker *worker) {
        test::counter_set(0, magic_number);
        current_worker = worker;
        current_pool = pool;
        sysv_signal(SIGTERM, [](int sig) { current_pool->running = false; });

        swoole_signal_set(SIGTERM, [](int sig) {
            DEBUG() << "value: " << test::counter_incr(0) << "; "
                    << "SIGTERM, stop worker\n";
            current_pool->stop(current_worker);
        });

        usleep(10);
    };

    pool.onMessage = [](ProcessPool *pool, RecvData *msg) {
        DEBUG() << "value: " << test::counter_incr(0) << "; "
                << "onMessage, kill\n";
        kill(pool->master_pid, SIGTERM);
    };

    // start
    ASSERT_EQ(pool.start(), SW_OK);

    EventData msg{};
    msg.info.len = 128;
    swoole_random_string(msg.data, msg.info.len);
    int worker_id = -1;
    pool.dispatch_sync(&msg, &worker_id);

    // wait
    ASSERT_EQ(pool.wait(), SW_OK);

    pool.destroy();

    ASSERT_EQ(test::counter_get(0), magic_number + 2);

    swoole_signal_clear();
    sysv_signal(SIGTERM, SIG_DFL);
}

TEST(process_pool, async) {
    test_async_pool();
    // ASSERT_EQ(test::spawn_exec_and_wait([]() { test_async_pool(); }), 0);
}

static void test_async_pool_with_mb() {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);
    ASSERT_EQ(pool.create_message_bus(), SW_OK);

    if (swoole_timer_is_available()) {
        swoole_timer_free();
    }
    swoole_signal_clear();

    // init
    pool.set_max_packet_size(8192);
    pool.set_protocol(SW_PROTOCOL_TASK);
    test::counter_init();
    pool.async = true;

    pool.onWorkerStart = [](ProcessPool *pool, Worker *worker) {
        current_worker = worker;
        current_pool = pool;

        test::counter_incr_and_put_log(0, "onWorkerStart");

        swoole_signal_set(SIGTERM, [](int sig) {
            test::counter_incr_and_put_log(0, "SIGTERM, stop worker");
            current_pool->stop(sw_worker());
        });

        usleep(10);
    };

    pool.onWorkerStop = [](ProcessPool *pool, Worker *worker) {
        current_worker = worker;
        current_pool = pool;

        test::counter_incr_and_put_log(0, "onWorkerStop");
    };

    pool.onWorkerExit = [](ProcessPool *pool, Worker *worker) { test::counter_incr_and_put_log(0, "onWorkerExit"); };

    pool.onStart = [](ProcessPool *pool) {
        current_pool = pool;
        swoole_signal_set(SIGTERM, [](int sig) { current_pool->running = false; });
        swoole_signal_set(SIGIO, [](int sig) { current_pool->read_message = true; });

        test::counter_incr_and_put_log(0, "onStart");

        swoole_timer_after(100, [pool](TIMER_PARAMS) {
            pool->send_message(0, SW_STRL("detach"));

            swoole_timer_after(100, [pool](TIMER_PARAMS) { pool->send_message(0, SW_STRL("shutdown")); });
        });
    };

    pool.onShutdown = [](ProcessPool *pool) { test::counter_incr_and_put_log(0, "onShutdown"); };

    pool.onMessage = [](ProcessPool *pool, RecvData *msg) {
        auto req = std::string(msg->data, msg->info.len);

        if (req == "detach") {
            test::counter_incr_and_put_log(0, "onMessage, detach");
            ASSERT_TRUE(pool->detach());
        } else if ((req == "shutdown")) {
            test::counter_incr_and_put_log(0, "onMessage, shutdown");
            pool->shutdown();
        }
    };

    // start
    ASSERT_EQ(pool.start(), SW_OK);
    // wait
    ASSERT_EQ(pool.wait(), SW_OK);

    pool.destroy();

    ASSERT_GE(test::counter_get(0), 8);

    swoole_signal_clear();
    sysv_signal(SIGTERM, SIG_DFL);
    sysv_signal(SIGIO, SIG_DFL);
}

TEST(process_pool, async_mb) {
    test_async_pool_with_mb();
}

TEST(process_pool, async_worker_exits_when_pipe_is_broken) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);
    ASSERT_EQ(pool.create_message_bus(), SW_OK);

    if (swoole_timer_is_available()) {
        swoole_timer_free();
    }
    swoole_signal_clear();

    pool.set_max_packet_size(8192);
    pool.set_protocol(SW_PROTOCOL_TASK);
    test::counter_init();
    pool.async = true;

    pool.onWorkerStart = [](ProcessPool *pool, Worker *worker) {
        current_worker = worker;
        current_pool = pool;
        swoole_signal_set(SIGTERM, [](int sig) { current_pool->stop(sw_worker()); });

        // A datagram pipe never reports EOF, so raise the error event by hand: the worker must leave on its own.
        swoole_timer_after(100, [worker](TIMER_PARAMS) {
            Event ev{};
            ev.fd = worker->pipe_worker->get_fd();
            ev.socket = worker->pipe_worker;
            ev.type = SW_FD_PIPE;
            sw_reactor()->trigger_close_event(&ev);
        });
    };

    // counter 1: workers that left; counter 2: those seen before the pool itself asks them to stop
    pool.onWorkerStop = [](ProcessPool *pool, Worker *worker) { test::counter_incr(1); };

    pool.onStart = [](ProcessPool *pool) {
        current_pool = pool;
        swoole_signal_set(SIGTERM, [](int sig) { current_pool->running = false; });

        swoole_timer_after(500, [pool](TIMER_PARAMS) {
            test::counter_incr(2, test::counter_get(1));
            pool->shutdown();
        });
    };

    pool.onMessage = [](ProcessPool *pool, RecvData *msg) {};

    ASSERT_EQ(pool.start(), SW_OK);
    ASSERT_EQ(pool.wait(), SW_OK);
    pool.destroy();

    ASSERT_GE(test::counter_get(2), 1);

    swoole_signal_clear();
    sysv_signal(SIGTERM, SIG_DFL);
}

TEST(process_pool, mb1) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_NONE), SW_OK);
    ASSERT_EQ(pool.create_message_bus(), SW_ERR);
    ASSERT_ERREQ(SW_ERROR_OPERATION_NOT_SUPPORT);

    pool.destroy();
}

TEST(process_pool, mb2) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);
    ASSERT_EQ(pool.create_message_bus(), SW_OK);
    ASSERT_EQ(pool.create_message_bus(), SW_ERR);
    ASSERT_ERREQ(SW_ERROR_WRONG_OPERATION);

    pool.destroy();
}

TEST(process_pool, socket) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_SOCKET), SW_OK);
    ASSERT_EQ(pool.start(), SW_ERR);
    ASSERT_ERREQ(SW_ERROR_WRONG_OPERATION);

    pool.destroy();
}

TEST(process_pool, listen) {
    ProcessPool pool{};
    auto port = TEST_PORT + __LINE__;
    ASSERT_EQ(pool.create(1, 0, SW_IPC_SOCKET), SW_OK);
    ASSERT_EQ(pool.listen("127.0.0.1", port, 128), SW_OK);

    pool.set_protocol(SW_PROTOCOL_STREAM);

    size_t size = 2048;
    String rmem(size);
    rmem.append_random_bytes(size - 1);
    rmem.append('\0');

    String wmem(size);
    wmem.append_random_bytes(size - 1);
    wmem.append('\0');

    pool.ptr = &wmem;

    pool.onMessage = [](ProcessPool *pool, RecvData *msg) {
        String *wmem = (String *) pool->ptr;
        ASSERT_EQ(pool->response(wmem->str, wmem->length), SW_OK);
        ASSERT_EQ(pool->response(nullptr, 999), SW_ERR);
        ASSERT_ERREQ(SW_ERROR_INVALID_PARAMS);
        ASSERT_EQ(pool->response(wmem->str, 0), SW_ERR);
        ASSERT_ERREQ(SW_ERROR_INVALID_PARAMS);
    };

    current_pool = &pool;
    sysv_signal(SIGTERM, [](int sig) { current_pool->running = false; });

    ASSERT_EQ(pool.start(), SW_OK);

    std::thread t1([&]() {
        swoole_signal_block_all();

        network::SyncClient c(SW_SOCK_TCP);
        c.connect("127.0.0.1", port);

        uint32_t pkt_len = htonl(rmem.length);

        c.send((char *) &pkt_len, sizeof(pkt_len));
        c.send(rmem.str, rmem.length);
        char buf[4096];

        EXPECT_EQ(c.recv((char *) &pkt_len, sizeof(pkt_len)), 4);
        c.recv(buf, ntohl(pkt_len));

        EXPECT_MEMEQ(buf, wmem.str, wmem.length);

        ASSERT_EQ(pool.response(wmem.str, wmem.length), SW_ERR);
        ASSERT_ERREQ(SW_ERROR_INVALID_PARAMS);

        c.close();

        kill(getpid(), SIGTERM);
    });

    ASSERT_EQ(pool.wait(), SW_OK);
    pool.destroy();

    sysv_signal(SIGTERM, SIG_DFL);

    t1.join();
}

TEST(process_pool, listen_stream_response_is_scoped_to_one_client) {
    ProcessPool pool{};
    auto port = swoole::test::get_random_port();
    ASSERT_EQ(pool.create(1, 0, SW_IPC_SOCKET), SW_OK);
    ASSERT_EQ(pool.listen("127.0.0.1", port, 128), SW_OK);
    pool.set_protocol(SW_PROTOCOL_STREAM);
    pool.onMessage = [](ProcessPool *pool, RecvData *msg) {
        if (msg->data[0] == 'a') {
            EXPECT_EQ(pool->response(SW_STRL("one")), SW_OK);
            EXPECT_EQ(pool->response(SW_STRL("two")), SW_OK);
        } else {
            pool->running = false;
        }
    };

    network::SyncClient first(SW_SOCK_TCP);
    network::SyncClient second(SW_SOCK_TCP);
    ASSERT_TRUE(first.connect("127.0.0.1", port, 1));
    ASSERT_TRUE(second.connect("127.0.0.1", port, 1));
    ASSERT_EQ(first.send(SW_STRL("\0\0\0\1a")), 5);
    ASSERT_EQ(second.send(SW_STRL("\0\0\0\1b")), 5);

    auto *worker = pool.get_worker(0);
    worker->init();
    pool.running = true;
    pool.main_loop(&pool, worker);

    char frame[10];
    ASSERT_EQ(first.recv(frame, sizeof(frame), MSG_WAITALL), sizeof(frame));
    EXPECT_MEMEQ(frame, "\0\0\0\6onetwo", sizeof(frame));
    EXPECT_EQ(first.recv(frame, 1), 0);
    EXPECT_EQ(second.recv(frame, 1), 0);
    EXPECT_EQ(pool.stream_info_->last_connection, nullptr);
    EXPECT_EQ(pool.response(SW_STRL("late")), SW_ERR);
    pool.destroy();
}

TEST(process_pool, listen_rejects_truncated_stream_packet) {
    ProcessPool pool{};
    auto port = swoole::test::get_random_port();
    ASSERT_EQ(pool.create(1, 0, SW_IPC_SOCKET), SW_OK);
    ASSERT_EQ(pool.listen("127.0.0.1", port, 128), SW_OK);

    pool.set_max_packet_size(64);
    pool.set_protocol(SW_PROTOCOL_STREAM);

    std::vector<std::string> messages;
    pool.ptr = &messages;
    pool.onMessage = [](ProcessPool *pool, RecvData *msg) {
        auto *messages = static_cast<std::vector<std::string> *>(pool->ptr);
        messages->emplace_back(msg->data, msg->info.len);
        if (messages->back() == "sentinel") {
            pool->running = false;
        }
    };

    auto send_frame = [port](uint32_t length, const std::string &payload, size_t header_size = sizeof(uint32_t)) {
        network::SyncClient client(SW_SOCK_TCP);
        ASSERT_TRUE(client.connect("127.0.0.1", port));
        const uint32_t header = htonl(length);
        ASSERT_EQ(client.send(reinterpret_cast<const char *>(&header), header_size), static_cast<ssize_t>(header_size));
        if (!payload.empty()) {
            ASSERT_EQ(client.send(payload), static_cast<ssize_t>(payload.size()));
        }
        ASSERT_EQ(client.get_client()->shutdown(SHUT_WR), SW_OK);
    };
    ASSERT_NO_FATAL_FAILURE(send_frame(8, "message1"));
    ASSERT_NO_FATAL_FAILURE(send_frame(8, "", 3));
    ASSERT_NO_FATAL_FAILURE(send_frame(0, ""));
    ASSERT_NO_FATAL_FAILURE(send_frame(65, ""));
    ASSERT_NO_FATAL_FAILURE(send_frame(8, "xx"));
    ASSERT_NO_FATAL_FAILURE(send_frame(64, std::string(64, 'a')));
    ASSERT_NO_FATAL_FAILURE(send_frame(8, "sentinel"));

    auto *worker = pool.get_worker(0);
    worker->init();
    pool.running = true;
    pool.main_loop(&pool, worker);
    pool.destroy();

    ASSERT_EQ(messages.size(), 3);
    EXPECT_EQ(messages[0], "message1");
    EXPECT_EQ(messages[1], std::string(64, 'a'));
    EXPECT_EQ(messages[2], "sentinel");
}

TEST(process_pool, listen_rejects_truncated_task_packet) {
    ProcessPool pool{};
    auto port = swoole::test::get_random_port();
    ASSERT_EQ(pool.create(1, 0, SW_IPC_SOCKET), SW_OK);
    ASSERT_EQ(pool.listen("127.0.0.1", port, 128), SW_OK);
    pool.set_protocol(SW_PROTOCOL_TASK);

    std::vector<std::string> messages;
    pool.ptr = &messages;
    pool.onTask = [](ProcessPool *pool, Worker *worker, EventData *task) -> int {
        auto *messages = static_cast<std::vector<std::string> *>(pool->ptr);
        messages->emplace_back(task->data, task->info.len);
        if (messages->back() == "sentinel") {
            pool->running = false;
        }
        return SW_OK;
    };

    EventData event1{};
    EventData event2{};
    EventData event3{};
    event1.info.len = 8;
    event2.info.len = 8;
    event3.info.len = 8;
    memcpy(event1.data, SW_STRL("message1"));
    memcpy(event2.data, SW_STRL("xx"));
    memcpy(event3.data, SW_STRL("sentinel"));

    network::SyncClient c1(SW_SOCK_TCP);
    network::SyncClient c2(SW_SOCK_TCP);
    network::SyncClient c3(SW_SOCK_TCP);
    ASSERT_TRUE(c1.connect("127.0.0.1", port));
    ASSERT_TRUE(c2.connect("127.0.0.1", port));
    ASSERT_TRUE(c3.connect("127.0.0.1", port));

    uint32_t packet_len = htonl(event1.size());
    ASSERT_EQ(c1.send((char *) &packet_len, sizeof(packet_len)), static_cast<ssize_t>(sizeof(packet_len)));
    ASSERT_EQ(c1.send(reinterpret_cast<char *>(&event1), event1.size()), event1.size());

    packet_len = htonl(event2.size());
    ASSERT_EQ(c2.send((char *) &packet_len, sizeof(packet_len)), static_cast<ssize_t>(sizeof(packet_len)));
    ASSERT_EQ(c2.send(reinterpret_cast<char *>(&event2), sizeof(event2.info) + 2),
              static_cast<ssize_t>(sizeof(event2.info) + 2));
    ASSERT_EQ(c2.get_client()->shutdown(SHUT_WR), SW_OK);

    packet_len = htonl(event3.size());
    ASSERT_EQ(c3.send((char *) &packet_len, sizeof(packet_len)), static_cast<ssize_t>(sizeof(packet_len)));
    ASSERT_EQ(c3.send(reinterpret_cast<char *>(&event3), event3.size()), event3.size());

    auto *worker = pool.get_worker(0);
    worker->init();
    pool.running = true;
    pool.main_loop(&pool, worker);
    pool.destroy();

    ASSERT_EQ(messages.size(), 2);
    EXPECT_EQ(messages[0], "message1");
    EXPECT_EQ(messages[1], "sentinel");
}

const char *test_sock = "/tmp/swoole_process_pool.sock";

TEST(process_pool, listen_unixsock) {
    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_SOCKET), SW_OK);
    ASSERT_EQ(pool.listen(test_sock, 128), SW_OK);

    pool.set_protocol(SW_PROTOCOL_STREAM);

    size_t size = 2048;
    String rmem(size);
    rmem.append_random_bytes(size - 1);
    rmem.append('\0');

    String wmem(size);
    wmem.append_random_bytes(size - 1);
    wmem.append('\0');

    pool.ptr = &wmem;

    pool.onMessage = [](ProcessPool *pool, RecvData *msg) {
        String *wmem = (String *) pool->ptr;
        pool->response(wmem->str, wmem->length);
    };

    current_pool = &pool;
    sysv_signal(SIGTERM, [](int sig) { current_pool->running = false; });

    ASSERT_EQ(pool.start(), SW_OK);

    std::thread t1([&]() {
        swoole_signal_block_all();

        network::SyncClient c(SW_SOCK_UNIX_STREAM);
        c.connect(test_sock, 0);

        uint32_t pkt_len = htonl(rmem.length);

        c.send((char *) &pkt_len, sizeof(pkt_len));
        c.send(rmem.str, rmem.length);
        char buf[4096];

        EXPECT_EQ(c.recv((char *) &pkt_len, sizeof(pkt_len)), 4);
        c.recv(buf, ntohl(pkt_len));

        EXPECT_MEMEQ(buf, wmem.str, wmem.length);

        c.close();

        kill(getpid(), SIGTERM);
    });

    ASSERT_EQ(pool.wait(), SW_OK);

    pool.destroy();

    sysv_signal(SIGTERM, SIG_DFL);

    t1.join();
}

TEST(process_pool, worker) {
    Worker worker{};
    worker.init();

    ASSERT_TRUE(worker.is_running());
    ASSERT_GT(worker.start_time, 0);
    worker.set_max_request(1000, 200);

    ASSERT_GT(SwooleWG.max_request, 1000);
    ASSERT_LE(SwooleWG.max_request, 1200);

    worker.shutdown();
    ASSERT_TRUE(worker.is_shutdown());

    swoole_set_worker_type(SW_USER_WORKER);
    ASSERT_EQ(swoole_get_worker_symbol(), '@');

    swoole_set_worker_type(SW_TASK_WORKER);
    ASSERT_EQ(swoole_get_worker_symbol(), '^');

    swoole_set_worker_type(SW_WORKER);
    ASSERT_EQ(swoole_get_worker_symbol(), '*');

    swoole_set_worker_type(SW_MASTER);
    ASSERT_EQ(swoole_get_worker_symbol(), '#');

    swoole_set_worker_type(SW_MANAGER);
    ASSERT_EQ(swoole_get_worker_symbol(), '$');

    worker.set_status_to_idle();
    ASSERT_TRUE(worker.is_idle());
    ASSERT_FALSE(worker.is_busy());

    worker.set_status_to_busy();
    ASSERT_FALSE(worker.is_idle());
    ASSERT_TRUE(worker.is_busy());

    worker.set_status(SW_WORKER_EXIT);
    ASSERT_FALSE(worker.is_idle());
    ASSERT_FALSE(worker.is_busy());
}

TEST(process_pool, add_worker) {
    Worker worker{};
    worker.pid = getpid();

    ProcessPool pool{};
    ASSERT_EQ(pool.create(1, 0, SW_IPC_UNIXSOCK), SW_OK);

    pool.add_worker(&worker);

    auto *worker2 = pool.get_worker_by_pid(getpid());
    ASSERT_EQ(&worker, worker2);

    ASSERT_TRUE(pool.del_worker(worker2));
}

TEST(process_pool, reload_from_child_exit_callback) {
    ProcessPool pool{};
    test::counter_init();
    ASSERT_EQ(pool.create(2), SW_OK);
    pool.max_wait_time = 1;
    pool.main_loop = nullptr;
    pool.onWorkerStart = [](ProcessPool *, Worker *worker) {
        swoole_signal_set(SIGTERM, [](int) { sw_worker()->shutdown(); });
        test::counter_incr(worker->id);
        while (!worker->is_shutdown()) {
            usleep(1000);
        }
    };
    pool.onWorkerNotFound = [](ProcessPool *pool, const ExitStatus &status) -> int {
        if (status.get_pid() != test::counter_get(6) || test::counter_incr(27) != 1 || !pool->reload()) {
            test::counter_incr(26);
        }
        return SW_OK;
    };
    pool.onBeforeReload = [](ProcessPool *) { test::counter_incr(24); };
    pool.onAfterReload = [](ProcessPool *pool) {
        if (pool->get_worker(1)->pid == test::counter_get(5)) {
            test::counter_incr(26);
        }
        test::counter_incr(25);
    };
    auto watchdog = swoole_timer_after(5000, [&pool](TIMER_PARAMS) {
        test::counter_set(31, 1);
        pool.running = false;
    });
    auto completion = swoole_timer_tick(10, [&pool](TIMER_PARAMS) {
        if (test::counter_get(25) == 1 && test::counter_get(0) == 2 && test::counter_get(1) == 2) {
            swoole_timer_del(tnode);
            pool.running = false;
        }
    });
    ASSERT_EQ(pool.start(), SW_OK);
    test::counter_set(5, pool.get_worker(1)->pid);
    const auto deadline = microtime() + 3;
    while ((test::counter_get(0) != 1 || test::counter_get(1) != 1) && microtime() < deadline) {
        usleep(1000);
    }
    // Reaping an unrelated child invokes this callback after reload initialization in wait().
    const auto child_pid = fork();
    ASSERT_GE(child_pid, 0);
    if (child_pid == 0) {
        _exit(0);
    }
    test::counter_set(6, child_pid);
    EXPECT_EQ(pool.wait(), SW_OK);
    swoole_timer_clear(watchdog);
    if (swoole_timer_exists(completion)) {
        swoole_timer_clear(completion);
    }
    EXPECT_EQ(test::counter_get(31), 0);
    EXPECT_EQ(test::counter_get(26), 0);
    EXPECT_EQ(test::counter_get(24), 1);
    EXPECT_EQ(test::counter_get(25), 1);
    EXPECT_EQ(test::counter_get(27), 1);
    EXPECT_EQ(test::counter_get(0), 2);
    EXPECT_EQ(test::counter_get(1), 2);
    pool.destroy();
    swoole_timer_free();
    swoole_signal_clear();
}

TEST(process_pool, reload_reaped_worker) {
    ProcessPool pool{};
    test::counter_init();
    ASSERT_EQ(pool.create(2), SW_OK);
    pool.max_wait_time = 1;
    pool.main_loop = nullptr;
    pool.onWorkerStart = [](ProcessPool *, Worker *worker) {
        swoole_signal_set(SIGTERM, [](int) { sw_worker()->shutdown(); });
        if (test::counter_incr(worker->id) == 1 && worker->id == 0) {
            while (!test::counter_get(8)) {
                usleep(1000);
            }
            _exit(0);
        }
        while (!worker->is_shutdown()) {
            usleep(1000);
        }
    };
    pool.onAfterReload = [](ProcessPool *) { test::counter_incr(25); };
    current_pool = &pool;
    swoole_signal_set(
        SIGCHLD,
        [](int) {
            if (test::counter_incr(10) == 1 && !current_pool->reload()) {
                test::counter_incr(26);
            }
        },
        true);
    swoole_timer_after(5000, [&pool](TIMER_PARAMS) {
        test::counter_set(31, 1);
        pool.running = false;
    });
    swoole_timer_tick(10, [&pool](TIMER_PARAMS) {
        if (test::counter_get(25) == 1 && test::counter_get(0) == 2 && test::counter_get(1) == 2) {
            swoole_timer_del(tnode);
            pool.running = false;
        }
    });
    ASSERT_EQ(pool.start(), SW_OK);
    test::counter_set(8, 1);
    siginfo_t info{};
    int rc;
    do {
        rc = waitid(P_PID, pool.get_worker(0)->pid, &info, WEXITED | WNOWAIT);
    } while (rc < 0 && errno == EINTR);
    EXPECT_EQ(rc, 0);
    EXPECT_EQ(pool.wait(), SW_OK);
    pool.destroy();
    swoole_timer_free();
    swoole_signal_dispatch();
    swoole_signal_clear();
    EXPECT_EQ(test::counter_get(31), 0);
    EXPECT_EQ(test::counter_get(26), 0);
    EXPECT_EQ(test::counter_get(0), 2);
    EXPECT_EQ(test::counter_get(1), 2);
    EXPECT_EQ(test::counter_get(25), 1);
}
