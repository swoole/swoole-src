#include "test_core.h"
#include "swoole_server.h"
#include "swoole_util.h"

#include <memory>
#include <fcntl.h>
#include <stdexcept>
#include <thread>

using namespace swoole;

namespace {
class ServerCommandTest : public testing::Test {
  protected:
    void SetUp() override {
        previous_worker = SwooleWG.worker;
        previous_shutdown = SwooleWG.shutdown;
        SwooleWG.shutdown = false;
        SwooleWG.worker = &worker;
        ASSERT_TRUE(server.add_command(
            "echo", Server::Command::ALL_PROCESS, [](Server *, const std::string &message) { return message; }));
        server.set_started(true);
    }
    void TearDown() override {
        server.set_started(false);
        SwooleWG.worker = previous_worker;
        SwooleWG.shutdown = previous_shutdown;
    }

    Server server{Server::MODE_BASE};
    Worker worker{};
    Worker *previous_worker = nullptr;
    bool previous_shutdown = false;
};

class ThreadCommandTest : public testing::Test {
  protected:
    void SetUp() override {
        previous_thread_type = swoole_get_thread_type();
        swoole_set_thread_type(Server::THREAD_MASTER);
        ASSERT_TRUE(server.add_command(
            "echo", Server::Command::ALL_PROCESS, [](Server *, const std::string &message) { return message; }));
        server.set_started(true);
    }

    void TearDown() override {
        server.set_started(false);
        swoole_set_thread_type(previous_thread_type);
    }

    Server server{Server::MODE_THREAD};
    uint8_t previous_thread_type = 0;
};

class TaskCommandTest : public testing::Test {
  protected:
    void SetUp() override {
        previous_worker = SwooleWG;
        SwooleWG = {};
        SwooleWG.type = SW_MASTER;
        SwooleWG.pid = getpid();
        server.worker_num = server.reactor_num = server.task_worker_num = 1;
        ASSERT_NE(server.add_port(SW_SOCK_TCP, TEST_HOST, 0), nullptr);
        ASSERT_EQ(server.create(), SW_OK);
        ASSERT_TRUE(server.add_command(
            "echo", Server::Command::TASK_WORKER, [](Server *, const std::string &message) { return message; }));
        server.set_started(true);
    }

    void TearDown() override {
        server.set_started(false);
        server.destroy();
        SwooleWG = previous_worker;
    }

    void receive(EventData *message) {
        auto *socket = server.get_task_worker_pool()->workers[0].pipe_worker;
        // A dispatch has already succeeded; never wait indefinitely for a missing packet.
        ASSERT_GE(socket->recv(message, sizeof(*message), MSG_DONTWAIT), static_cast<ssize_t>(sizeof(DataHead)));
    }

    Server server{Server::MODE_PROCESS};
    WorkerGlobal previous_worker{};
};
}  // namespace

TEST_F(TaskCommandTest, commands_preserve_payload_without_changing_task_statistics) {
    constexpr int64_t first_id = (int64_t{1} << 40) + 7;
    server.command_current_request_id = first_id;
    const std::string payload("before\0after", 12);
    int64_t request_id = -1;
    bool completed = false;
    ASSERT_TRUE(server.command(0,
                               Server::Command::TASK_WORKER,
                               "echo",
                               payload,
                               [&](Server *, const std::string &result) {
                                   EXPECT_EQ(result, payload);
                                   completed = true;
                               },
                               &request_id,
                               {}));
    EXPECT_EQ(server.get_tasking_num(), 0);
    EXPECT_EQ(server.get_task_count(), 0);
    EventData message{};
    receive(&message);
    EXPECT_EQ(message.info.type, SW_SERVER_EVENT_COMMAND_REQUEST);
    EXPECT_EQ(request_id, first_id);
    EXPECT_EQ(message.info.fd, request_id);
    EXPECT_EQ(message.info.server_fd, server.commands.at("echo").id);
    EXPECT_EQ(std::string(message.data, message.info.len), payload);
    server.call_command_callback(request_id, payload);
    EXPECT_TRUE(completed);
    EXPECT_TRUE(server.command_callbacks.empty());
}

TEST_F(TaskCommandTest, commands_do_not_disturb_real_queued_tasks) {
    EventData task{};
    ASSERT_TRUE(Server::task_pack(&task, "task", 4));
    int destination = 0;
    ASSERT_TRUE(server.task(&task, &destination));
    EXPECT_EQ(server.get_tasking_num(), 1);
    EXPECT_EQ(server.get_task_count(), 1);
    ASSERT_TRUE(
        server.command(0, Server::Command::TASK_WORKER, "echo", "message", [](Server *, const std::string &) {}));
    EXPECT_EQ(server.get_tasking_num(), 1);
    EXPECT_EQ(server.get_task_count(), 1);
    EventData received{};
    receive(&received);
    EXPECT_EQ(received.info.type, SW_SERVER_EVENT_TASK);
    // The PHP onTask entry performs this decrement for a real task, but never for a command.
    server.decrement_tasking_num();
    receive(&received);
    EXPECT_EQ(received.info.type, SW_SERVER_EVENT_COMMAND_REQUEST);
    EXPECT_EQ(server.get_tasking_num(), 0);
    EXPECT_EQ(server.get_task_count(), 1);
    server.cancel_command(received.info.fd);
}

TEST_F(TaskCommandTest, failed_dispatch_releases_callbacks_and_preserves_task_statistics) {
    server.get_task_worker_pool()->workers[0].pipe_master->close_fd();
    auto owner = std::make_shared<int>(42);
    std::weak_ptr<int> lifetime = owner;
    Server::Command::Callback callback = [owner](Server *, const std::string &) { ADD_FAILURE(); };
    owner.reset();
    EXPECT_FALSE(server.command(0, Server::Command::TASK_WORKER, "echo", "message", callback));
    callback = nullptr;
    EXPECT_TRUE(lifetime.expired());
    EXPECT_TRUE(server.command_callbacks.empty());
    EXPECT_EQ(server.get_tasking_num(), 0);
    EXPECT_EQ(server.get_task_count(), 0);

    EventData task{};
    ASSERT_TRUE(Server::task_pack(&task, "task", 4));
    int destination = 0;
    EXPECT_FALSE(server.task(&task, &destination));
    EXPECT_EQ(server.get_tasking_num(), 0);
    EXPECT_EQ(server.get_task_count(), 0);
}

TEST(server_command, releases_command_pipe_when_abandoned_before_start) {
    std::unique_ptr<Server> server(new Server(Server::MODE_PROCESS));
    ASSERT_TRUE(server->add_command(
        "echo", Server::Command::MASTER, [](Server *, const std::string &message) { return message; }));
    const int master_fd = server->pipe_command->get_socket(true)->get_fd();
    const int worker_fd = server->pipe_command->get_socket(false)->get_fd();
    server.reset();
    if (sw_reactor()) {
        sw_reactor()->execute_end_callbacks();
    }
    EXPECT_EQ(fcntl(master_fd, F_GETFD), -1);
    EXPECT_EQ(errno, EBADF);
    EXPECT_EQ(fcntl(worker_fd, F_GETFD), -1);
    EXPECT_EQ(errno, EBADF);
}

TEST(server_command, command_pipe_outlives_borrowed_message_bus_wrappers) {
    std::unique_ptr<Server> server(new Server(Server::MODE_PROCESS));
    server->worker_num = server->reactor_num = 1;
    ASSERT_NE(server->add_port(SW_SOCK_TCP, TEST_HOST, 0), nullptr);
    ASSERT_EQ(server->create(), SW_OK);
    ASSERT_TRUE(server->add_command(
        "echo", Server::Command::MASTER, [](Server *, const std::string &message) { return message; }));
    const auto *master_socket = server->pipe_command->get_socket(true);
    const auto *worker_socket = server->pipe_command->get_socket(false);
    const int master_fd = master_socket->get_fd();
    const int worker_fd = worker_socket->get_fd();
    server->message_bus.init_pipe_socket(master_socket);
    server->get_thread(0)->message_bus.init_pipe_socket(worker_socket);
    server->destroy();
    if (sw_reactor()) {
        sw_reactor()->execute_end_callbacks();
    }
    // Destroying reactor-slot wrappers must not close the Server-owned endpoints.
    EXPECT_NE(fcntl(master_fd, F_GETFD), -1);
    EXPECT_NE(fcntl(worker_fd, F_GETFD), -1);
    server.reset();
    if (sw_reactor()) {
        sw_reactor()->execute_end_callbacks();
    }
    EXPECT_EQ(fcntl(master_fd, F_GETFD), -1);
    EXPECT_EQ(errno, EBADF);
    EXPECT_EQ(fcntl(worker_fd, F_GETFD), -1);
    EXPECT_EQ(errno, EBADF);
}

TEST_F(ThreadCommandTest, master_command_executes_and_completes_on_its_owner) {
    const auto owner = std::this_thread::get_id();
    size_t calls = 0;
    server.command_handlers.at(server.commands.at("echo").id) = [owner](Server *, const std::string &message) {
        EXPECT_EQ(std::this_thread::get_id(), owner);
        return message;
    };
    EXPECT_TRUE(server.command(0, Server::Command::MASTER, "echo", "message", [&](Server *, const std::string &reply) {
        EXPECT_EQ(std::this_thread::get_id(), owner);
        EXPECT_EQ(reply, "message");
        calls++;
    }));
    EXPECT_EQ(calls, 1u);
    EXPECT_TRUE(server.command_callbacks.empty());
}

TEST_F(ThreadCommandTest, unsupported_targets_do_not_allocate_requests) {
    const auto initial_id = server.command_current_request_id;
    for (const auto target : {Server::Command::MANAGER,
                              Server::Command::EVENT_WORKER,
                              Server::Command::TASK_WORKER,
                              Server::Command::REACTOR_THREAD}) {
        EXPECT_FALSE(server.command(0, target, "echo", "message", [](Server *, const std::string &) {
            ADD_FAILURE() << "unexpected response";
        }));
        EXPECT_ERREQ(SW_ERROR_OPERATION_NOT_SUPPORT);
        EXPECT_EQ(server.command_current_request_id, initial_id);
        EXPECT_TRUE(server.command_callbacks.empty());
    }
}

TEST_F(ThreadCommandTest, other_threads_cannot_access_the_request_registry) {
    const auto initial_id = server.command_current_request_id;
    std::thread caller([this] {
        for (const auto role : {Server::THREAD_NORMAL, Server::THREAD_WORKER, Server::THREAD_REACTOR}) {
            swoole_set_thread_type(role);
            EXPECT_FALSE(
                server.command(0, Server::Command::MASTER, "echo", "message", [](Server *, const std::string &) {
                    ADD_FAILURE() << "unexpected response";
                }));
            EXPECT_ERREQ(SW_ERROR_SERVER_UNRELATED_THREAD);
        }
    });
    caller.join();
    EXPECT_EQ(server.command_current_request_id, initial_id);
    EXPECT_TRUE(server.command_callbacks.empty());
}

TEST_F(ServerCommandTest, chunked_response_preserves_request_id_and_binary_payload) {
    UnixSocket pipe(false, SOCK_DGRAM);
    ASSERT_TRUE(pipe.ready());
    auto &bus = server.message_bus;
    bus.set_buffer_size(sizeof(DataHead) + 128);
    bus.alloc_buffer();

    constexpr int64_t request_id = (int64_t{1} << 40) + 7;
    std::string payload(300, 'x');
    payload[127] = '\0';
    SendData request{};
    request.info.type = SW_SERVER_EVENT_COMMAND_REQUEST;
    request.info.server_fd = server.commands.at("echo").id;
    request.info.fd = request_id;
    request.info.len = payload.size();
    request.data = payload.data();
    bus.pass(&request);
    server.call_command_handler(bus, 3, pipe.get_socket(true));

    std::string reply;
    server.command_callbacks.emplace(request_id, [&](Server *, const std::string &result) { reply = result; });
    Reactor reactor;
    reactor.ptr = &server;
    Event event{};
    event.socket = pipe.get_socket(false);
    ASSERT_EQ(Server::accept_command_result(&reactor, &event), SW_OK);
    EXPECT_EQ(bus.get_buffer()->info.type, SW_SERVER_EVENT_COMMAND_RESPONSE);
    EXPECT_EQ(bus.get_buffer()->info.reactor_id, 3);
    EXPECT_EQ(reply, payload);
    EXPECT_TRUE(server.command_callbacks.empty());
    EXPECT_TRUE(bus.empty());
}

TEST(server_command, callback_is_consumed_before_invocation) {
    Server server(Server::MODE_BASE);
    int calls = 0;
    auto owner = std::make_shared<int>(42);
    std::weak_ptr<int> lifetime = owner;
    server.command_callbacks.emplace(7, [owner, &calls](Server *server, const std::string &result) {
        EXPECT_EQ(result, "first");
        EXPECT_EQ(server->command_callbacks.count(7), 0u);
        ++calls;
        server->command_callbacks.emplace(7, [&calls](Server *, const std::string &) { ++calls; });
    });
    owner.reset();
    server.call_command_callback(7, "first");
    EXPECT_EQ(calls, 1);
    EXPECT_TRUE(lifetime.expired());
    ASSERT_EQ(server.command_callbacks.count(7), 1u);
    server.call_command_callback(7, "second");
    EXPECT_EQ(calls, 2);
    EXPECT_TRUE(server.command_callbacks.empty());
}

TEST(server_command, throwing_callback_releases_captures) {
    Server server(Server::MODE_BASE);
    auto owner = std::make_shared<int>(42);
    std::weak_ptr<int> lifetime = owner;
    server.command_callbacks.emplace(7,
                                     [owner](Server *, const std::string &) { throw std::runtime_error("callback"); });
    owner.reset();
    EXPECT_THROW(server.call_command_callback(7, "result"), std::runtime_error);
    EXPECT_TRUE(server.command_callbacks.empty());
    EXPECT_TRUE(lifetime.expired());
}

TEST_F(ServerCommandTest, synchronous_commands_release_callbacks) {
    int calls = 0;
    for (int i = 0; i < 64; ++i) {
        auto owner = std::make_shared<int>(i);
        std::weak_ptr<int> lifetime = owner;
        Server::Command::Callback callback = [owner, &calls](Server *server, const std::string &result) {
            EXPECT_EQ(result, "message");
            EXPECT_TRUE(server->command_callbacks.empty());
            ++calls;
        };
        owner.reset();
        EXPECT_TRUE(server.command(0, Server::Command::MASTER, "echo", "message", callback));
        callback = nullptr;
        EXPECT_TRUE(lifetime.expired());
        EXPECT_TRUE(server.command_callbacks.empty());
    }
    EXPECT_TRUE(server.command(
        0, Server::Command::EVENT_WORKER, "echo", "message", [&](Server *, const std::string &) { ++calls; }));
    EXPECT_EQ(calls, 65);
}

TEST_F(ServerCommandTest, handler_and_callback_exceptions_do_not_leave_pending_requests) {
    EXPECT_THROW(server.command(0,
                                Server::Command::MASTER,
                                "echo",
                                "message",
                                [](Server *, const std::string &) { throw std::runtime_error("callback"); }),
                 std::runtime_error);
    EXPECT_TRUE(server.command_callbacks.empty());
    server.command_handlers.at(server.commands.at("echo").id) = [](Server *, const std::string &) -> std::string {
        throw std::runtime_error("handler");
    };
    EXPECT_THROW(server.command(0,
                                Server::Command::MASTER,
                                "echo",
                                "message",
                                [](Server *, const std::string &) { ADD_FAILURE() << "unexpected response"; }),
                 std::runtime_error);
    EXPECT_TRUE(server.command_callbacks.empty());
}

TEST_F(ServerCommandTest, invalid_dispatch_does_not_retain_callback) {
    const std::pair<Server::Command::ProcessType, WorkerId> targets[] = {
        {Server::Command::EVENT_WORKER, server.worker_num},
        {Server::Command::TASK_WORKER, server.task_worker_num},
        {Server::Command::REACTOR_THREAD, 0},
        {static_cast<Server::Command::ProcessType>(0), 0},
    };
    for (const auto &target : targets) {
        EXPECT_FALSE(server.command(target.second, target.first, "echo", "message", [](Server *, const std::string &) {
            ADD_FAILURE() << "unexpected response";
        }));
        EXPECT_TRUE(server.command_callbacks.empty());
    }
    EventData packet{};
    EXPECT_FALSE(server.command(
        0, Server::Command::MANAGER, "echo", std::string(sizeof(packet.data), 'x'), [](Server *, const std::string &) {
            ADD_FAILURE() << "unexpected response";
        }));
    EXPECT_TRUE(server.command_callbacks.empty());
}

TEST_F(ServerCommandTest, callback_copy_failure_does_not_publish_empty_request) {
    struct Callback {
        bool &fail;
        explicit Callback(bool &fail) : fail(fail) {}
        Callback(const Callback &other) : fail(other.fail) {
            if (fail) {
                throw std::runtime_error("copy");
            }
        }
        void operator()(Server *, const std::string &) const {}
    };
    bool fail = false;
    Server::Command::Callback callback = Callback(fail);
    fail = true;
    EXPECT_THROW(server.command(0, Server::Command::MASTER, "echo", "message", callback), std::runtime_error);
    EXPECT_TRUE(server.command_callbacks.empty());
}

TEST(server_command, handler_copy_failure_rolls_back_registration) {
    struct Handler {
        bool &fail;
        explicit Handler(bool &fail) : fail(fail) {}
        Handler(const Handler &other) : fail(other.fail) {
            if (fail) {
                throw std::runtime_error("copy");
            }
        }
        std::string operator()(Server *, const std::string &message) const {
            return message;
        }
    };
    Server server(Server::MODE_BASE);
    bool fail = false;
    Server::Command::Handler handler = Handler(fail);
    fail = true;
    EXPECT_THROW(server.add_command("echo", Server::Command::MASTER, handler), std::runtime_error);
    EXPECT_TRUE(server.commands.empty());
    EXPECT_TRUE(server.command_handlers.empty());
    fail = false;
    EXPECT_TRUE(server.add_command("echo", Server::Command::MASTER, handler));
}

TEST(server_command, cancel_retires_reply_and_releases_its_resources_once) {
    Server server(Server::MODE_BASE);
    auto owner = std::make_shared<int>(42);
    std::weak_ptr<int> lifetime = owner;
    server.command_callbacks.emplace(7, [owner](Server *, const std::string &) { ADD_FAILURE(); });
    owner.reset();
    EXPECT_TRUE(server.cancel_command(7));
    EXPECT_TRUE(lifetime.expired());
    EXPECT_FALSE(server.cancel_command(7));
    server.call_command_callback(7, "late reply");
    EXPECT_TRUE(server.command_callbacks.empty());
}

TEST(server_command, shutdown_detaches_requests_before_failure_callbacks) {
    Server server(Server::MODE_BASE);
    int failed = 0;
    for (int64_t id : {7, 8}) {
        server.command_callbacks.emplace(id,
                                         Server::Command::Request([](Server *, const std::string &) { ADD_FAILURE(); },
                                                                  [&](Server *server) {
                                                                      EXPECT_TRUE(server->command_callbacks.empty());
                                                                      EXPECT_FALSE(server->cancel_command(7));
                                                                      server->call_command_callback(8, "late reply");
                                                                      server->cancel_all_commands();
                                                                      ++failed;
                                                                  }));
    }
    server.cancel_all_commands();
    EXPECT_EQ(failed, 2);
    server.cancel_all_commands();
    EXPECT_EQ(failed, 2);
}

TEST_F(ServerCommandTest, reports_the_registered_request_id) {
    int64_t request_id = -1;
    bool completed = false;
    EXPECT_TRUE(server.command(
        0,
        Server::Command::MASTER,
        "echo",
        "message",
        [&](Server *, const std::string &) {
            EXPECT_GE(request_id, 0);
            EXPECT_EQ(server.command_callbacks.count(request_id), 0u);
            completed = true;
        },
        &request_id,
        [](Server *) { ADD_FAILURE(); }));
    EXPECT_TRUE(completed);
}

TEST_F(ServerCommandTest, stopped_owner_cannot_register_more_commands) {
    server.running = false;
    EXPECT_FALSE(server.command(
        0, Server::Command::MASTER, "echo", "message", [](Server *, const std::string &) { ADD_FAILURE(); }));
    EXPECT_ERREQ(SW_ERROR_WRONG_OPERATION);
    EXPECT_TRUE(server.command_callbacks.empty());
    server.running = true;
    SwooleWG.shutdown = true;
    EXPECT_FALSE(server.command(
        0, Server::Command::MASTER, "echo", "message", [](Server *, const std::string &) { ADD_FAILURE(); }));
    EXPECT_TRUE(server.command_callbacks.empty());
}
