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
  | Author: Tianfeng Han  <rango@swoole.com>                             |
  +----------------------------------------------------------------------+
*/

#include "swoole_server.h"
#include "swoole_util.h"

#include <dirent.h>
#include <algorithm>
#include <cmath>
#include <deque>

namespace swoole {
using network::Socket;

// A replacement reads the ordinary worker pipe. Only FINISH messages cross this
// private channel; PHP task waiters and their accumulated results stay in their owner.
struct Server::TaskResultChannel {
    Server *server;
    Socket *receiver = nullptr;
    struct Forwarder {
        Socket *socket;
        TimerNode *expiry_timer = nullptr;
        std::deque<std::string> messages;

        void cancel_expiry_timer() {
            if (expiry_timer) {
                if (swoole_timer_is_available()) {
                    swoole_timer_del(expiry_timer);
                }
                expiry_timer = nullptr;
            }
        }

        ~Forwarder() {
            cancel_expiry_timer();
            socket->free();
        }
    };
    std::unordered_map<uint32_t, std::unique_ptr<Forwarder>> forwarders;
    size_t queued_bytes = 0;
    TimerNode *retry_timer = nullptr;

    void cancel_retry() {
        if (retry_timer) {
            if (swoole_timer_is_available()) {
                swoole_timer_del(retry_timer);
            }
            retry_timer = nullptr;
        }
    }

    void schedule_retry() {
        if (retry_timer) {
            return;
        }
        // ENOBUFS is resource pressure, not necessarily a socket-writability transition.
        // In particular, macOS poll() can stay asleep after the peer drains its datagram queue.
        retry_timer = swoole_timer_add(10L, true, [this](Timer *, TimerNode *node) {
            for (auto iter = forwarders.begin(); iter != forwarders.end();) {
                const auto pid = (iter++)->first;
                flush(pid);
            }
            if (queued_bytes == 0 && retry_timer == node) {
                cancel_retry();
            }
        });
        if (!retry_timer) {
            swoole_warning("failed to schedule task result forwarding retry");
        }
    }

    static void discard(const EventData *result) {
        if ((result->info.ext_flags & SW_TASK_TMPFILE) && result->info.len == sizeof(PacketTask)) {
            PacketTask packet{};
            memcpy(&packet, result->data, sizeof(packet));
            packet.tmpfile[sizeof(packet.tmpfile) - 1] = '\0';
            unlink(packet.tmpfile);
        }
    }

    void discard_queue(Forwarder &forwarder) {
        for (const auto &message : forwarder.messages) {
            EventData result;
            memcpy(&result, message.data(), message.size());
            discard(&result);
            queued_bytes -= message.size();
        }
        forwarder.messages.clear();
        if (queued_bytes == 0) {
            cancel_retry();
        }
    }

    explicit TaskResultChannel(Server *serv) : server(serv) {
        auto *reactor = sw_reactor();
        reactor->set_handler(SW_FD_TASK_RESULT, SW_EVENT_READ, [](Reactor *reactor, Event *event) -> int {
            auto *serv = static_cast<Server *>(reactor->ptr);
            for (uint32_t i = 0; i < SW_WORKER_MAX_RECV_CHUNK_COUNT; i++) {
                // One extra byte detects an oversized/truncated datagram.
                char buffer[sizeof(EventData) + 1];
                const auto n = event->socket->recv(buffer, sizeof(buffer), 0);
                if (n < 0) {
                    if (errno != EAGAIN && errno != EWOULDBLOCK) {
                        swoole_sys_warning("read forwarded task result failed");
                    }
                    break;
                }
                if (static_cast<size_t>(n) < sizeof(DataHead) || static_cast<size_t>(n) > sizeof(EventData)) {
                    continue;
                }
                EventData result;
                memcpy(&result, buffer, n);
                if (result.info.type != SW_SERVER_EVENT_FINISH || result.info.len > sizeof(result.data) ||
                    result.size() != static_cast<size_t>(n) ||
                    result.info.task_source_pid != static_cast<uint32_t>(swoole_get_worker_pid())) {
                    continue;
                }
                serv->finish_task(&result);
            }
            return SW_OK;
        });
        reactor->set_handler(SW_FD_TASK_RESULT, SW_EVENT_WRITE, [](Reactor *reactor, Event *event) -> int {
            auto *serv = static_cast<Server *>(reactor->ptr);
            auto &channel = *serv->task_result_channel_;
            auto pid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(event->socket->object));
            channel.flush(pid);
            return SW_OK;
        });
        reactor->set_handler(SW_FD_TASK_RESULT, SW_EVENT_ERROR, [](Reactor *reactor, Event *event) -> int {
            auto *serv = static_cast<Server *>(reactor->ptr);
            auto &channel = *serv->task_result_channel_;
            if (event->socket != channel.receiver) {
                auto pid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(event->socket->object));
                channel.flush(pid);
            }
            return SW_OK;
        });
        reactor->set_exit_condition(Reactor::EXIT_CONDITION_SERVER_TASK, [this](Reactor *, size_t &event_num) {
            // An idle reply receiver is internal. Coroutine waits and per-task
            // callbacks keep the reactor alive even without a timer or other socket.
            if (receiver && !receiver->removed && event_num > 0) {
                event_num--;
            }
            return server->pending_task_count_ == 0 && queued_bytes == 0;
        });
    }

    ~TaskResultChannel() {
        close();
    }

    void close() {
        cancel_retry();
        for (auto &entry : forwarders) {
            discard_queue(*entry.second);
        }
        forwarders.clear();
        if (receiver) {
            if (auto *reactor = sw_reactor()) {
                if (!receiver->removed) {
                    reactor->del(receiver);
                }
                // free() defers the close while a reactor exists. Close the FD now:
                // WorkerStop callbacks must not leave an undrained reply endpoint open.
                receiver->close_fd();
            }
            receiver->free();
            receiver = nullptr;
        }
    }

    bool listen() {
        // Housekeeping must not keep a draining worker alive. Its existing exit
        // budget already bounds any queued forwards after these timers are gone.
        for (auto &entry : forwarders) {
            entry.second->cancel_expiry_timer();
        }
        if (receiver) {
            return true;
        }
        const auto path = server->get_task_result_socket_path(getpid());
        auto *socket = make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_TASK_RESULT, SW_SOCK_NONBLOCK | SW_SOCK_CLOEXEC);
        if (!socket) {
            return false;
        }
        if (!socket->set_buffer_size(SW_IPC_MAX_SIZE * 2) || socket->bind(path) < 0 ||
            sw_reactor()->add(socket, SW_EVENT_READ) < 0) {
            socket->unlink_unix_path();
            socket->free();
            return false;
        }
        receiver = socket;
        return true;
    }

    void flush(uint32_t pid) {
        auto iter = forwarders.find(pid);
        if (iter == forwarders.end()) {
            return;
        }
        auto &forwarder = *iter->second;
        while (!forwarder.messages.empty()) {
            const auto &message = forwarder.messages.front();
            if (forwarder.socket->send(message.data(), message.size(), 0) != static_cast<ssize_t>(message.size())) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
                    if (errno == ENOBUFS) {
                        schedule_retry();
                    }
                    return;
                }
                swoole_sys_warning("forward task result to worker[%u] failed", pid);
                discard_queue(forwarder);
                forwarders.erase(iter);
                return;
            }
            queued_bytes -= message.size();
            forwarder.messages.pop_front();
        }
        // Keep the connected sender for subsequent replies to the same old worker.
        // An idle cached socket must not pin this worker's reactor during shutdown.
        if (!forwarder.socket->removed) {
            sw_reactor()->remove_write_event(forwarder.socket);
        }
        if (queued_bytes == 0) {
            cancel_retry();
        }
    }

    void forward(EventData *result) {
        const uint32_t pid = result->info.task_source_pid;
        auto iter = forwarders.find(pid);
        if (iter == forwarders.end()) {
            auto *socket = make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_TASK_RESULT, SW_SOCK_NONBLOCK | SW_SOCK_CLOEXEC);
            if (!socket) {
                discard(result);
                return;
            }
            auto forwarder = std::make_unique<Forwarder>();
            forwarder->socket = socket;
            socket->object = reinterpret_cast<void *>(static_cast<uintptr_t>(pid));
            const auto address = server->get_task_result_socket_path(pid);
            if (!socket->set_buffer_size(SW_IPC_MAX_SIZE * 2) || socket->connect(address, 0) < 0) {
                // The owner has already exited; never run its callback in this process.
                discard(result);
                return;
            }
            const uint64_t timeout_msec = static_cast<uint64_t>(server->max_wait_time) * 2000;
            const auto delay = static_cast<long>(clamp<uint64_t>(timeout_msec, SW_TIMER_MIN_MS, SW_TIMER_MAX_MS));
            forwarder->expiry_timer = swoole_timer_add(delay, false, [this, pid](Timer *, TimerNode *node) {
                auto iter = forwarders.find(pid);
                if (iter == forwarders.end() || iter->second->expiry_timer != node) {
                    return;
                }
                // The timer owns the executing node; the forwarder must not delete it.
                iter->second->expiry_timer = nullptr;
                discard_queue(*iter->second);
                forwarders.erase(iter);
            });
            if (!forwarder->expiry_timer) {
                swoole_warning("failed to schedule task result socket expiration");
                discard(result);
                return;
            }
            iter = forwarders.emplace(pid, std::move(forwarder)).first;
        }
        auto &forwarder = *iter->second;
        if (forwarder.messages.empty()) {
            const auto n = forwarder.socket->send(result, result->size(), 0);
            if (n == static_cast<ssize_t>(result->size())) {
                return;
            }
            if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS)) {
                swoole_sys_warning("forward task result to worker[%u] failed", pid);
                discard(result);
                forwarders.erase(iter);
                return;
            }
            if (errno == ENOBUFS) {
                schedule_retry();
            }
        }
        // Only backpressured sends copy the caller's message into an owned queue.
        // Preserve FIFO when this destination already has unsent replies.
        const size_t limit = Socket::default_buffer_size;
        if (result->size() > limit || queued_bytes > limit - result->size()) {
            swoole_error_log(SW_LOG_WARNING, SW_ERROR_SERVER_PIPE_BUFFER_FULL, "task result forwarding buffer is full");
            discard(result);
            return;
        }
        forwarder.messages.emplace_back(reinterpret_cast<const char *>(result), result->size());
        queued_bytes += result->size();
        if (forwarder.socket->removed && sw_reactor()->add(forwarder.socket, SW_EVENT_WRITE) < 0) {
            discard_queue(forwarder);
            forwarders.erase(iter);
        }
    }
};

std::string Server::get_task_result_socket_path(pid_t pid) const {
    return task_result_directory_ + '/' + std::to_string(pid) + ".sock";
}

Server::TaskResultChannel &Server::get_task_result_channel() {
    if (!task_result_channel_) {
        task_result_channel_ = std::make_shared<TaskResultChannel>(this);
    }
    return *task_result_channel_;
}

bool Server::prepare_task_result_channel() {
    if (!is_process_mode() || !is_event_worker() || task_worker_num == 0) {
        return true;
    }

    return get_task_result_channel().listen();
}

void Server::finish_task(EventData *result) {
    const auto context_flags = SW_TASK_COROUTINE | SW_TASK_CALLBACK;
    if (is_process_mode() && (result->info.ext_flags & context_flags) && result->info.task_source_pid != 0) {
        if (sw_unlikely(result->info.task_source_pid != static_cast<uint32_t>(swoole_get_worker_pid()))) {
            get_task_result_channel().forward(result);
            return;
        }
    }
    onFinish(this, result);
}

bool Server::create_task_result_directory(uid_t uid, gid_t gid) {
    char path[] = "/tmp/swoole.task-result.XXXXXX";
    if (!mkdtemp(path)) {
        return false;
    }
    task_result_directory_ = path;
    if ((uid != geteuid() || gid != getegid()) && chown(path, uid, gid) < 0) {
        destroy_task_result_directory();
        return false;
    }
    return true;
}

void Server::cleanup_task_result_socket(pid_t pid) const {
    if (pid == getpid() && task_result_channel_) {
        task_result_channel_->close();
    }
    if (!task_result_directory_.empty()) {
        unlink(get_task_result_socket_path(pid).c_str());
    }
}

void Server::destroy_task_result_directory() {
    if (task_result_directory_.empty()) {
        return;
    }
    if (auto *directory = opendir(task_result_directory_.c_str())) {
        while (auto *entry = readdir(directory)) {
            if (entry->d_name[0] != '.') {
                unlink((task_result_directory_ + '/' + entry->d_name).c_str());
            }
        }
        closedir(directory);
    }
    rmdir(task_result_directory_.c_str());
    task_result_directory_.clear();
}

static void TaskWorker_signal_init(ProcessPool *pool);
static int TaskWorker_onPipeReceive(Reactor *reactor, Event *event);
static int TaskWorker_loop_async(ProcessPool *pool, Worker *worker);
static void TaskWorker_onStart(ProcessPool *pool, Worker *worker);
static void TaskWorker_onStop(ProcessPool *pool, Worker *worker);
static int TaskWorker_onTask(ProcessPool *pool, Worker *worker, EventData *task);

static SW_THREAD_LOCAL EventData *latest_task = nullptr;

/**
 * after pool->create, before pool->start
 */
bool Server::init_task_workers() {
    ProcessPool *pool = get_task_worker_pool();
    pool->ptr = this;
    pool->onTask = TaskWorker_onTask;
    pool->onWorkerStart = TaskWorker_onStart;
    pool->onWorkerStop = TaskWorker_onStop;
    /**
     * Make the task worker support asynchronous
     */
    if (task_enable_coroutine) {
        if (task_ipc_mode == TASK_IPC_MSGQUEUE || task_ipc_mode == TASK_IPC_PREEMPTIVE) {
            swoole_error_log(
                SW_LOG_WARNING, SW_ERROR_WRONG_OPERATION, "cannot use msgqueue when task_enable_coroutine is enable");
            return false;
        }
        pool->main_loop = TaskWorker_loop_async;
    }
    if (task_ipc_mode == TASK_IPC_PREEMPTIVE) {
        pool->schedule_by_sysvmsg = true;
    }
    SW_LOOP_N(task_worker_num) {
        if (!create_worker(&pool->workers[i])) {
            return false;
        }
    }
    return true;
}

static int TaskWorker_call_command_handler(const ProcessPool *pool, const Worker *worker, EventData *req) {
    auto *serv = static_cast<Server *>(pool->ptr);
    int command_id = serv->get_command_id(req);
    const auto iter = serv->command_handlers.find(command_id);
    if (iter == serv->command_handlers.end()) {
        swoole_error_log(SW_LOG_ERROR, SW_ERROR_SERVER_INVALID_COMMAND, "Unknown command[%d]", command_id);
        return SW_OK;
    }

    Server::Command::Handler handler = iter->second;
    PacketPtr packet;
    if (!Server::task_unpack(req, sw_tg_buffer(), &packet)) {
        return SW_OK;
    }

    auto result = handler(serv, std::string(packet.data, packet.length));

    SendData task{};
    task.info.fd = serv->get_task_id(req);
    task.info.reactor_id = worker->id;
    task.info.server_fd = -1;
    task.info.type = SW_SERVER_EVENT_COMMAND_RESPONSE;
    task.info.len = result.length();
    task.data = result.c_str();

    return serv->message_bus.write(serv->get_command_reply_socket(), &task) ? SW_OK : SW_ERR;
}

static int TaskWorker_onTask(ProcessPool *pool, Worker *worker, EventData *task) {
    int ret = SW_OK;
    auto *serv = static_cast<Server *>(pool->ptr);
    auto *previous_task = latest_task;
    latest_task = task;
    ON_SCOPE_EXIT {
        // A later timer/WorkerStop callback must not borrow a returned stack frame.
        latest_task = previous_task;
    };

    worker->set_status_to_busy();
    if (task->info.type == SW_SERVER_EVENT_PIPE_MESSAGE) {
        serv->onPipeMessage(serv, task);
    } else if (task->info.type == SW_SERVER_EVENT_SHUTDOWN) {
        if (swoole_event_is_available()) {
            serv->stop_async_worker(worker);
        } else {
            worker->shutdown();
        }
        return SW_OK;
    } else if (task->info.type == SW_SERVER_EVENT_COMMAND_REQUEST) {
        ret = TaskWorker_call_command_handler(pool, worker, task);
    } else {
        ret = serv->onTask(serv, task);
        /**
         * only server task as requests,
         * do not increase the count for pipeline communication and command processing.
         */
        worker->add_request_count();
    }
    worker->set_status_to_idle();

    return ret;
}

void Server::task_dump(EventData *task) {
    char buf[1024];
    task->info.dump(buf, sizeof(buf));
    sw_printf("%s", buf);

    if (task->info.ext_flags & SW_TASK_TMPFILE) {
        auto pkg = reinterpret_cast<PacketTask *>(task->data);
        sw_printf("Task[tmpfile]=%.*s\n", (int) pkg->length, pkg->tmpfile);
    }
}

static bool TaskWorker_pack(EventData *task, const void *_data, size_t _length, TaskId task_id) {
    task->info = {};
    task->info.type = SW_SERVER_EVENT_TASK;
    task->info.fd = task_id;
    task->info.reactor_id = swoole_get_worker_id();
    static_assert(sizeof(pid_t) <= sizeof(task->info.task_source_pid), "task source PID must fit in the header");
    task->info.task_source_pid = static_cast<uint32_t>(swoole_get_worker_pid());
    task->info.time = microtime();

    if (sw_likely(_length < sizeof(task->data))) {
        memcpy(task->data, _data, _length);
        task->info.len = _length;
        return true;
    }

    PacketTask pkg{};
    File file = make_tmpfile();
    if (sw_unlikely(!file.ready())) {
        return false;
    }

    if (sw_unlikely(file.write_all(_data, _length) != _length)) {
        const int write_error = errno;
        file.close();
        unlink(file.get_path().c_str());
        errno = write_error;
        swoole_warning("write to tmpfile failed");
        return false;
    }

    task->info.len = sizeof(pkg);
    task->info.ext_flags |= SW_TASK_TMPFILE;
    swoole_strlcpy(pkg.tmpfile, file.get_path().c_str(), sizeof(pkg.tmpfile));
    pkg.length = _length;
    memcpy(task->data, &pkg, sizeof(pkg));

    return true;
}

bool Server::task_pack(EventData *task, const void *data, size_t length) {
    assert(SwooleG.task_id_counter != nullptr);
    auto &counter = *SwooleG.task_id_counter;
    TaskId current = counter.load(std::memory_order_relaxed);
    while (true) {
        if (sw_unlikely(current < 0 || current == LONG_MAX)) {
            task->info = {};
            task->info.fd = SW_ERR;
            swoole_error_log(SW_LOG_WARNING, EOVERFLOW, "task ID range exhausted");
            return false;
        }
        // Relaxed ordering is sufficient for uniqueness; IPC publishes the task payload.
        if (counter.compare_exchange_weak(current, current + 1, std::memory_order_relaxed)) {
            return TaskWorker_pack(task, data, length, current);
        }
    }
}

bool Server::task(EventData *_task, int *dst_worker_id, bool blocking) {
    const bool wait_for_result = is_process_mode() && (_task->info.ext_flags & (SW_TASK_COROUTINE | SW_TASK_CALLBACK));
    if (wait_for_result) {
        pending_task_count_++;
    }
    increment_tasking_num();

    swResultCode retval;
    if (blocking) {
        retval = get_task_worker_pool()->dispatch_sync(_task, dst_worker_id);
    } else {
        retval = get_task_worker_pool()->dispatch(_task, dst_worker_id);
    }

    if (retval == SW_OK) {
        increment_task_count();
        return true;
    }

    decrement_tasking_num();
    if (wait_for_result) {
        complete_task();
    }
    return false;
}

namespace {
class TaskWaiter {
    using Clock = std::chrono::steady_clock;
    Socket *socket_;
    const double timeout_;
    const Clock::time_point started_at_ = Clock::now();

    // Partial results and late notifications share one deadline after dispatch.
    int remaining_msec() const {
        if (timeout_ <= 0) {
            return -1;
        }
        const double elapsed = std::chrono::duration<double>(Clock::now() - started_at_).count();
        const double remaining = timeout_ - elapsed;
        // Round only once, at the poll boundary. Truncation can turn a short wait into a probe.
        return remaining > 0 ? static_cast<int>(std::min<double>(std::ceil(remaining * 1000), INT_MAX)) : 0;
    }

  public:
    TaskWaiter(Pipe *pipe, double timeout)
        : socket_(pipe->get_socket(false)), timeout_(timeout == 0 ? Socket::default_read_timeout : timeout) {}

    bool wait() const {
        if (!socket_->nonblock && !socket_->set_nonblock()) {
            swoole_set_last_error(sw_errno());
            return false;
        }
        while (true) {
            const int timeout_ms = remaining_msec();
            if (timeout_ms == 0) {
                swoole_set_last_error(SW_ERROR_SOCKET_POLL_TIMEOUT);
                sw_set_errno(EAGAIN);
                return false;
            }
            if (socket_->wait_event(timeout_ms, SW_EVENT_READ) < 0) {
                if (timeout_ms == INT_MAX && swoole_get_last_error() == SW_ERROR_SOCKET_POLL_TIMEOUT) {
                    continue;
                }
                return false;
            }
            uint64_t notify;
            const auto n = socket_->read(&notify, sizeof(notify));
            if (n >= 0) {
                return n > 0;
            }
            const int error = sw_errno();
            if (error != EINTR && socket_->catch_error(error) != SW_WAIT) {
                swoole_set_last_error(error);
                return false;
            }
        }
    }
};
}  // namespace

bool Server::task_sync(EventData *_task, int *dst_worker_id, double timeout) {
    EventData *task_result = get_task_result();
    Worker *worker = get_worker(swoole_get_worker_id());
    Pipe *pipe = task_notify_pipes.at(swoole_get_worker_id()).get();
    TaskId task_id = get_task_id(_task);
    do {
        std::lock_guard<Mutex> lock(*worker->lock);
        task_result->info = {};
        task_result->info.type = SW_SERVER_EVENT_TASK;
        task_result->info.fd = task_id;
    } while (0);
    bool handed_off = false;
    ON_SCOPE_EXIT {
        std::string abandoned_file;
        do {
            std::lock_guard<Mutex> lock(*worker->lock);
            if (get_task_id(task_result) != task_id || (task_result->info.ext_flags & SW_TASK_WAITALL)) {
                break;
            }
            if (task_result->info.type == SW_SERVER_EVENT_FINISH && !handed_off &&
                (task_result->info.ext_flags & SW_TASK_TMPFILE) && task_result->info.len == sizeof(PacketTask)) {
                // The producer published after this wait gave up; nobody will unpack the file.
                PacketTask pkg{};
                memcpy(&pkg, task_result->data, sizeof(pkg));
                pkg.tmpfile[sizeof(pkg.tmpfile) - 1] = '\0';
                abandoned_file = pkg.tmpfile;
            }
            if (task_result->info.type == SW_SERVER_EVENT_TASK ||
                (task_result->info.type == SW_SERVER_EVENT_FINISH && !handed_off)) {
                task_result->info = {};
            }
        } while (0);
        if (!abandoned_file.empty()) {
            unlink(abandoned_file.c_str());
        }
    };

    pipe->clean();

    if (!task(_task, dst_worker_id, true)) {
        return false;
    }

    TaskWaiter waiter(pipe, timeout);
    while (waiter.wait()) {
        std::lock_guard<Mutex> lock(*worker->lock);
        // A previous producer may notify after this wait has cleaned the pipe.
        if (task_result->info.type == SW_SERVER_EVENT_FINISH && get_task_id(task_result) == task_id) {
            handed_off = true;
            return true;
        }
    }

    return false;
}

int Server::MultiTask::find(TaskId task_id) const {
    auto iter = map.find(task_id);
    if (iter != map.end()) {
        return iter->second;
    } else {
        return -1;
    }
}

bool Server::MultiTask::unpack_results(const char *data, size_t length) const {
    size_t offset = 0;
    EventData result;
    while (offset < length) {
        const size_t remaining = length - offset;
        if (sw_unlikely(remaining < sizeof(result.info))) {
            swoole_error_log(SW_LOG_WARNING, SW_ERROR_PACKAGE_MALFORMED_DATA, "truncated task result header");
            return false;
        }

        // Records have variable lengths, so their headers need not be aligned.
        memcpy(&result.info, data + offset, sizeof(result.info));
        if (sw_unlikely(result.info.len > sizeof(result.data) || result.info.len > remaining - sizeof(result.info))) {
            swoole_error_log(SW_LOG_WARNING, SW_ERROR_PACKAGE_MALFORMED_DATA, "invalid task result length");
            return false;
        }

        const size_t record_size = sizeof(result.info) + result.info.len;
        const int index = find(ProcessPool::get_task_id(&result));
        if (sw_likely(index != -1)) {
            memcpy(result.data, data + offset + sizeof(result.info), result.info.len);
            unpack(index, &result);
        }
        offset += record_size;
    }
    return true;
}

// Shared by the waiting worker and the task workers. Writers serialize on the worker lock.
struct TaskBatchResult {
    sw_atomic_t finish_count;
    char path[SW_TASK_TMP_PATH_SIZE];
    sw_atomic_t error;

    // The caller holds the source worker's lock for both validation and publication.
    bool can_append(const DataHead &slot, const EventData &task) const {
        if (slot.type != SW_SERVER_EVENT_TASK || !(slot.ext_flags & SW_TASK_WAITALL) ||
            slot.msg_id != task.info.msg_id) {
            swoole_trace_log(SW_TRACE_SERVER,
                             "discard stale task batch result: task_id=%ld, batch_id=%llu, worker_id=%d",
                             ProcessPool::get_task_id(&task),
                             static_cast<unsigned long long>(task.info.msg_id),
                             task.info.reactor_id);
            return false;
        }
        if (sw_unlikely(error)) {
            swoole_set_last_error(error);
            return false;
        }
        return true;
    }

    int append(const EventData &packed) {
        File file(path, O_APPEND | O_WRONLY);
        if (!file.ready()) {
            return errno ? errno : EIO;
        }
        const size_t bytes = packed.size();
        swoole_trace_log(SW_TRACE_SERVER, "write %zu bytes to tmp file '%s'", bytes, path);
        errno = 0;
        if (file.write_all(&packed, bytes) != bytes) {
            return errno ? errno : EIO;
        }
        sw_atomic_fetch_add(&finish_count, 1);
        return 0;
    }
};

static_assert(sizeof(TaskBatchResult) <= sizeof(EventData::data), "task batch state must fit in the result slot");

bool Server::task_sync(MultiTask &mtask, double timeout) {
    WorkerId worker_id = swoole_get_worker_id();
    EventData *task_result = get_task_result();
    Pipe *pipe = task_notify_pipes.at(worker_id).get();
    Worker *worker = get_worker(worker_id);
    int dst_worker_id;

    File fp = make_tmpfile();
    if (!fp.ready()) {
        swoole_set_last_error(errno);
        return false;
    }

    std::string file_path = fp.get_path();
    TaskId batch_id = -1;
    ON_SCOPE_EXIT {
        do {
            std::lock_guard<Mutex> lock(*worker->lock);
            if (batch_id >= 0 && task_result->info.type == SW_SERVER_EVENT_TASK &&
                (task_result->info.ext_flags & SW_TASK_WAITALL) &&
                task_result->info.msg_id == static_cast<uint64_t>(batch_id)) {
                task_result->info = {};
            }
        } while (0);
        // Invalidate the slot before unlinking: a late producer must not reopen this
        // batch's file or append its result to the following batch's file.
        fp.close();
        unlink(file_path.c_str());
    };

    auto *batch = reinterpret_cast<TaskBatchResult *>(task_result->data);
    do {
        std::lock_guard<Mutex> lock(*worker->lock);
        // Keep the slot inactive until the first task supplies its batch id.
        task_result->info = {};
        batch->finish_count = 0;
        batch->error = 0;
        swoole_strlcpy(batch->path, file_path.c_str(), sizeof(batch->path));
    } while (0);

    // clear history task
    pipe->clean();

    auto n_task = mtask.count;
    SW_LOOP_N(mtask.count) {
        EventData buf;
        TaskId task_id = mtask.pack(i, &buf);
        if (task_id < 0) {
            swoole_warning("task pack failed");
            mtask.fail(i);
            n_task--;
            continue;
        }
        if (batch_id < 0) {
            batch_id = task_id;
            std::lock_guard<Mutex> lock(*worker->lock);
            task_result->info = {};
            task_result->info.type = SW_SERVER_EVENT_TASK;
            task_result->info.ext_flags = SW_TASK_WAITALL;
            task_result->info.msg_id = static_cast<uint64_t>(batch_id);
        }
        buf.info.msg_id = static_cast<uint64_t>(batch_id);
        buf.info.ext_flags |= SW_TASK_WAITALL;
        // task() already increments the dispatch counter and rolls it back on failure.
        dst_worker_id = -1;
        if (!task(&buf, &dst_worker_id, true)) {
            swoole_warning("failed to dispatch task");
            mtask.fail(i);
            n_task--;
            continue;
        }
        mtask.map[task_id] = i;
    }

    if (n_task == 0) {
        swoole_set_last_error(SW_ERROR_TASK_DISPATCH_FAIL);
        return false;
    }

    TaskWaiter waiter(pipe, timeout);
    while (sw_atomic_load_acquire(&batch->finish_count) < n_task && !sw_atomic_load_acquire(&batch->error)) {
        if (!waiter.wait()) {
            break;
        }
    }

    int batch_error;
    uint32_t completed;
    do {
        std::lock_guard<Mutex> lock(*worker->lock);
        // Once sealed, no producer can append another record to this batch.
        batch_error = batch->error;
        completed = batch->finish_count;
        task_result->info = {};
    } while (0);

    if (sw_unlikely(batch_error)) {
        // Only complete records can own temporary files. Never interpret a short trailing write.
        off_t offset = 0;
        EventData result;
        for (uint32_t i = 0; i < completed; i++) {
            if (fp.pread(&result.info, sizeof(result.info), offset) != sizeof(result.info) ||
                result.info.len > sizeof(result.data)) {
                break;
            }
            offset += sizeof(result.info);
            if ((result.info.ext_flags & SW_TASK_TMPFILE) && result.info.len == sizeof(PacketTask) &&
                fp.pread(result.data, sizeof(PacketTask), offset) == sizeof(PacketTask)) {
                TaskResultChannel::discard(&result);
            }
            offset += result.info.len;
        }
        swoole_set_last_error(batch_error);
        return false;
    }

    fp.close();
    // Let callers distinguish an empty (timed-out) batch from a failed result-file read.
    swoole_set_last_error(0);
    auto content = file_get_contents(file_path);
    if (!content) {
        return false;
    }

    return mtask.unpack_results(content->str, content->length);
}

bool Server::task_unpack(EventData *task, String *buffer, PacketPtr *packet) {
    if (sw_unlikely(task->info.len > sizeof(task->data) ||
                    ((task->info.ext_flags & SW_TASK_TMPFILE) && task->info.len != sizeof(PacketTask)))) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_PACKAGE_MALFORMED_DATA, "invalid task packet length");
        return false;
    }
    if (sw_likely(!(task->info.ext_flags & SW_TASK_TMPFILE))) {
        packet->data = task->data;
        packet->length = task->info.len;
        return true;
    }

    PacketTask _pkg{};
    memcpy(&_pkg, task->data, sizeof(_pkg));
    if (sw_unlikely(memchr(_pkg.tmpfile, '\0', sizeof(_pkg.tmpfile)) == nullptr)) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_PACKAGE_MALFORMED_DATA, "unterminated task tmpfile path");
        return false;
    }

    File fp(_pkg.tmpfile, O_RDONLY);
    if (!fp.ready()) {
        swoole_sys_warning("open(%s) failed", _pkg.tmpfile);
        return false;
    }
    if (buffer->size < _pkg.length) {
        buffer->extend(_pkg.length);
    }
    if (fp.read_all(buffer->str, _pkg.length) != _pkg.length) {
        return false;
    }
    if (!(task->info.ext_flags & SW_TASK_PEEK)) {
        unlink(_pkg.tmpfile);
    }
    buffer->length = _pkg.length;
    packet->data = buffer->str;
    packet->length = buffer->length;
    return true;
}

static void TaskWorker_signal_init(ProcessPool *pool) {
    auto *serv = static_cast<Server *>(pool->ptr);
    if (serv->is_thread_mode()) {
        return;
    }
    swoole_signal_set(SIGHUP, SIG_IGN);
    swoole_signal_set(SIGPIPE, SIG_IGN);
    swoole_signal_set(SIGUSR1, SIG_IGN);
    swoole_signal_set(SIGUSR2, SIG_IGN);
    swoole_signal_set(SIGTERM, Server::worker_signal_handler);
    // Synchronous workers have no reactor: reopen logs at worker_end_callback(),
    // never from a signal interrupting Logger::put(), malloc() or stdio.
    swoole_signal_set(SIGWINCH, Server::worker_signal_handler, true);
#ifdef SIGRTMIN
    swoole_signal_set(SIGRTMIN, Server::worker_signal_handler, true);
#endif
}

static void TaskWorker_onStart(ProcessPool *pool, Worker *worker) {
    auto serv = static_cast<Server *>(pool->ptr);

    swoole_set_worker_id(worker->id);
    swoole_set_worker_type(SW_TASK_WORKER);
    /**
     * Make the task worker support asynchronous
     */
    if (serv->task_enable_coroutine) {
        if (swoole_event_init(0) < 0) {
            swoole_error("[TaskWorker] create reactor failed");
            return;
        }
    } else {
        SwooleTG.reactor = nullptr;
    }
    // Only a task process owns its signal backend. Task threads share this setting with
    // the master, whose handlers and cleanup must keep using the same backend.
    if (!serv->is_thread_mode()) {
        SwooleG.enable_signalfd = serv->task_enable_coroutine;
    }

    worker->init();
    worker->set_max_request(pool->max_request, pool->max_request_grace);
    TaskWorker_signal_init(pool);
    if (!serv->worker_start_callback(worker)) {
        _exit(EXIT_FAILURE);
    }
}

static void TaskWorker_onStop(ProcessPool *pool, Worker *worker) {
    swoole_event_free();
    auto *serv = static_cast<Server *>(pool->ptr);
    serv->worker_stop_callback(worker);
}

/**
 * receive data from worker process
 */
static int TaskWorker_onPipeReceive(Reactor *reactor, Event *event) {
    EventData task;
    auto *pool = static_cast<ProcessPool *>(reactor->ptr);
    Worker *worker = sw_worker();
    auto *serv = static_cast<Server *>(pool->ptr);

    if (event->socket->read(&task, sizeof(task)) > 0) {
        int retval = pool->onTask(pool, worker, &task);
        // maximum number of requests, process will exit.
        if (worker->has_exceeded_max_request()) {
            serv->stop_async_worker(worker);
        }
        return retval;
    } else {
        swoole_sys_warning("read(%d, %ld) failed", event->fd, sizeof(task));
        return SW_ERR;
    }
}

/**
 * async task worker
 */
static int TaskWorker_loop_async(ProcessPool *pool, Worker *worker) {
    auto *serv = static_cast<Server *>(pool->ptr);
    Socket *socket = serv->get_worker_pipe_worker_in_message_bus(worker);
    worker->set_status_to_idle();

    socket->set_nonblock();
    sw_reactor()->ptr = pool;
    swoole_event_add(socket, SW_EVENT_READ);
    swoole_event_set_handler(SW_FD_PIPE, SW_EVENT_READ, TaskWorker_onPipeReceive);

    for (uint i = 0; i < serv->worker_num + serv->task_worker_num; i++) {
        worker = serv->get_worker(i);
        serv->get_worker_pipe_worker_in_message_bus(worker)->buffer_size = UINT_MAX;
        serv->get_worker_pipe_master_in_message_bus(worker)->buffer_size = UINT_MAX;
    }

    return swoole_event_wait();
}

/**
 * Send the task result to worker
 */
bool Server::finish(const char *data, size_t data_len, int flags, const EventData *current_task) {
    if (task_worker_num < 1) {
        swoole_warning("cannot use Server::task()/Server::finish() method, because no set [task_worker_num]");
        return false;
    }
    if (current_task == nullptr) {
        current_task = latest_task;
    }
    if (!current_task) {
        swoole_warning("Server::finish() requires an active task context");
        return false;
    }
    if (current_task->info.type == SW_SERVER_EVENT_PIPE_MESSAGE) {
        swoole_warning("Server::task()/Server::finish() is not supported in onPipeMessage callback");
        return false;
    }
    if (current_task->info.ext_flags & SW_TASK_NOREPLY) {
        swoole_warning("Server::finish() can only be used in the worker process");
        return false;
    }

    uint16_t source_worker_id = current_task->info.reactor_id;
    if (source_worker_id >= worker_num) {
        swoole_warning("invalid event worker id[%d]", source_worker_id);
        return false;
    }
    Worker *worker = get_worker(source_worker_id);

    ssize_t retval;
    // for swoole_server_task
    if (current_task->info.ext_flags & SW_TASK_NONBLOCK) {
        // write to file
        EventData buf;
        if (!TaskWorker_pack(&buf, data, data_len, get_task_id(current_task))) {
            swoole_warning("large task pack failed()");
            return false;
        }
        // callback function
        if (current_task->info.ext_flags & SW_TASK_CALLBACK) {
            flags |= SW_TASK_CALLBACK;
        } else if (current_task->info.ext_flags & SW_TASK_COROUTINE) {
            flags |= SW_TASK_COROUTINE;
        }
        buf.info.ext_flags |= flags;
        buf.info.type = SW_SERVER_EVENT_FINISH;
        buf.info.task_source_pid = current_task->info.task_source_pid;

        if (worker->pool->use_socket && worker->pool->stream_info_->last_connection) {
            uint32_t _len = htonl(data_len);
            retval = worker->pool->stream_info_->last_connection->send_sync((void *) &_len, sizeof(_len));
            if (retval > 0) {
                retval = worker->pool->stream_info_->last_connection->send_sync(data, data_len);
            }
        } else {
            retval = send_to_worker_from_worker(worker, &buf, buf.size(), SW_PIPE_MASTER);
        }
    } else {
        EventData *result = &task_results[source_worker_id];
        auto *batch = (current_task->info.ext_flags & SW_TASK_WAITALL)
                          ? reinterpret_cast<TaskBatchResult *>(result->data)
                          : nullptr;
        const TaskId task_id = get_task_id(current_task);
        auto slot_is_current = [&]() {
            if (batch) {
                return batch->can_append(result->info, *current_task);
            }
            if (result->info.type != SW_SERVER_EVENT_TASK || (result->info.ext_flags & SW_TASK_WAITALL) ||
                get_task_id(result) != task_id) {
                swoole_trace_log(
                    SW_TRACE_SERVER, "discard stale task result: task_id=%ld, worker_id=%d", task_id, source_worker_id);
                return false;
            }
            return true;
        };

        EventData packed;
        const bool large = data_len >= sizeof(packed.data);
        if (large) {
            // Avoid writing a private result file for a waiter that has already left.
            std::lock_guard<Mutex> lock(*worker->lock);
            if (!slot_is_current()) {
                return false;
            }
        }

        auto pack_result = [&]() {
            if (!TaskWorker_pack(&packed, data, data_len, task_id)) {
                return errno ? errno : EIO;
            }
            packed.info.ext_flags |= flags;
            packed.info.type = SW_SERVER_EVENT_FINISH;
            return 0;
        };

        // Only inline batch results are packed under the slot lock.
        const bool inline_batch = batch && !large;
        int result_error = inline_batch ? 0 : pack_result();
        if (sw_unlikely(result_error && !batch)) {
            swoole_warning("large task pack failed()");
            return false;
        }

        bool current;
        {
            // The waiter may have reused the slot while the private file was being written.
            std::lock_guard<Mutex> lock(*worker->lock);
            current = slot_is_current();
            if (current && batch) {
                if (inline_batch) {
                    result_error = pack_result();
                }
                if (!result_error) {
                    result_error = batch->append(packed);
                }
                if (sw_unlikely(result_error)) {
                    // Stop further appends but still notify the waiter.
                    sw_atomic_store_release(&batch->error, result_error);
                }
            } else if (current) {
                memcpy(result, &packed, packed.size());
            }
        }

        if (large && (!current || result_error)) {
            TaskResultChannel::discard(&packed);
        }
        if (!current) {
            return false;
        }

        uint64_t flag = 1;
        Pipe *pipe = task_notify_pipes.at(source_worker_id).get();
        while (true) {
            retval = pipe->write(&flag, sizeof(flag));
            auto _sock = pipe->get_socket(true);
            if (retval < 0 && _sock->catch_write_error(errno) == SW_WAIT) {
                if (_sock->wait_event(-1, SW_EVENT_WRITE) == 0) {
                    continue;
                }
            }
            break;
        }
        if (sw_unlikely(result_error)) {
            swoole_set_last_error(result_error);
            return false;
        }
    }
    if (retval < 0) {
        if (errno == EAGAIN || errno == ETIMEDOUT || swoole_get_last_error() == SW_ERROR_SOCKET_POLL_TIMEOUT) {
            swoole_error_log(SW_LOG_WARNING, SW_ERROR_SERVER_SEND_TO_WOKER_TIMEOUT, "send result to worker timed out");
        } else {
            swoole_sys_warning("send result to worker failed");
        }
        return false;
    }
    return true;
}
}  // namespace swoole
