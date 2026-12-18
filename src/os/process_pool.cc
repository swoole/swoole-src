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

#include "swoole_memory.h"
#include "swoole_socket.h"
#include "swoole_string.h"
#include "swoole_msg_queue.h"
#include "swoole_pipe.h"
#include "swoole_server.h"
#include "swoole_util.h"
#include "swoole_process_pool.h"
#include "swoole_client.h"
#include "swoole_api.h"

SW_THREAD_LOCAL swoole::WorkerGlobal SwooleWG = {};

namespace swoole {

using network::Socket;
using network::Stream;

ExitStatus wait_process(const std::function<bool()> &should_wait) {
#ifdef _WIN32
    return should_wait() ? wait_process() : wait_process(-1, WNOHANG);
#else
    sigset_t blocked_signals, previous_mask;
    sigfillset(&blocked_signals);
    if (sigprocmask(SIG_BLOCK, &blocked_signals, &previous_mask) < 0) {
        return {-1, 0};
    }

    auto exit_status = wait_process(-1, WNOHANG);
    if (exit_status.get_pid() == 0 && !SwooleG.signal_alarm && !SwooleG.signal_dispatch && should_wait()) {
        // Unlike waitpid(), sigsuspend() needs a handler to wake for SIGCHLD.
        // Standalone process pools may still use its default disposition.
        struct sigaction previous_action{}, wake_action{};
        const bool install_handler =
            sigaction(SIGCHLD, nullptr, &previous_action) == 0 && previous_action.sa_handler == SIG_DFL;
        if (install_handler) {
            wake_action = previous_action;
            wake_action.sa_handler = [](int) {};
            sigaction(SIGCHLD, &wake_action, nullptr);
        }
        // A reload, message, timer or child-exit signal arriving after the state check
        // must remain pending until sigsuspend() atomically restores the old mask.
        sigsuspend(&previous_mask);
        exit_status = wait_process(-1, WNOHANG);
        if (install_handler) {
            const auto wait_error = errno;
            sigaction(SIGCHLD, &previous_action, nullptr);
            errno = wait_error;
        }
    }

    const auto wait_error = errno;
    sigprocmask(SIG_SETMASK, &previous_mask, nullptr);
    errno = wait_error;
    return exit_status;
#endif
}

static inline swReturnCode catch_system_error(int error) {
    switch (error) {
    case SW_SUCCESS:
    case EAGAIN:
    case EINTR:
    case ETIMEDOUT:
        return SW_CONTINUE;
    default:
        return SW_ERROR;
    }
}

static inline void worker_end_callback() {
    swoole_timer_select();
    swoole_signal_dispatch();
}

/**
 * Process manager
 */
int ProcessPool::create(uint32_t _worker_num, key_t _msgqueue_key, swIPCMode _ipc_mode, int _msgqueue_perms) {
#ifndef HAVE_MSGQUEUE
    if (_ipc_mode == SW_IPC_MSGQUEUE) {
        swoole_warning("current platform does not support `sysvmsg`");
        return SW_ERR;
    }
#endif
    worker_num = _worker_num;
    /**
     * Shared memory is used here
     */
    const size_t workers_size = static_cast<size_t>(_worker_num) * sizeof(Worker);
    if (workers_size > UINT32_MAX) {
        swoole_warning("worker_num[%u] is too large", _worker_num);
        return SW_ERR;
    }
    try {
        workers = static_cast<Worker *>(sw_mem_pool()->alloc(static_cast<uint32_t>(workers_size)));
    } catch (const std::exception &e) {
        // The global pool serves small allocations only and reports oversized requests by exception.
        swoole_warning("worker_num[%u] is too large: %s", _worker_num, e.what());
        return SW_ERR;
    }
    if (workers == nullptr) {
        swoole_sys_warning("malloc[1] failed");
        return SW_ERR;
    }

    if (create_message_box(SW_MESSAGE_BOX_SIZE) < 0) {
        return SW_ERR;
    }

    if (_ipc_mode == SW_IPC_MSGQUEUE) {
        use_msgqueue = 1;
        msgqueue_key = _msgqueue_key;
        queue = new MsgQueue(msgqueue_key, true, _msgqueue_perms);
        if (!queue->ready()) {
            delete queue;
            queue = nullptr;
            return SW_ERR;
        }
    } else if (_ipc_mode == SW_IPC_UNIXSOCK) {
        auto worker_pipes = std::make_unique<std::vector<std::shared_ptr<UnixSocket>>>();
        worker_pipes->reserve(_worker_num);
        SW_LOOP_N(_worker_num) {
            auto sock = std::make_shared<UnixSocket>(true, SOCK_DGRAM);
            if (!sock->ready()) {
                return SW_ERR;
            }
            worker_pipes->push_back(sock);
            workers[i].pipe_master = sock->get_socket(true);
            workers[i].pipe_worker = sock->get_socket(false);
            workers[i].pipe_object = sock.get();
        }
        pipes = worker_pipes.release();
    } else if (_ipc_mode == SW_IPC_SOCKET) {
        use_socket = 1;
        stream_info_ = new StreamInfo();
    } else {
        _ipc_mode = SW_IPC_NONE;
    }

    map_ = new std::unordered_map<pid_t, Worker *>;
    ipc_mode = _ipc_mode;
    main_loop = run_with_task_protocol;
    protocol_type_ = SW_PROTOCOL_TASK;
    set_max_packet_size(SW_INPUT_BUFFER_SIZE);
    max_wait_time = SW_WORKER_MAX_WAIT_TIME;

    SW_LOOP_N(_worker_num) {
        workers[i].pool = this;
    }

    return SW_OK;
}

int ProcessPool::create_message_box(size_t memory_size) {
    message_box = Channel::make(memory_size, sizeof(EventData), SW_CHAN_LOCK | SW_CHAN_SHM);
    if (message_box == nullptr) {
        return SW_ERR;
    }
    return SW_OK;
}

int ProcessPool::create_message_bus() {
    if (ipc_mode != SW_IPC_UNIXSOCK) {
        swoole_error_log(
            SW_LOG_WARNING, SW_ERROR_OPERATION_NOT_SUPPORT, "not support, ipc_mode must be SW_IPC_UNIXSOCK");
        return SW_ERR;
    }
    if (message_bus) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_WRONG_OPERATION, "the message bus has been created");
        return SW_ERR;
    }
    message_bus_msg_id = static_cast<sw_atomic_long_t *>(sw_mem_pool()->alloc(sizeof(sw_atomic_long_t)));
    if (message_bus_msg_id == nullptr) {
        swoole_sys_warning("malloc[1] failed");
        return SW_ERR;
    }
    *message_bus_msg_id = 1;
    message_bus = new MessageBus();
    message_bus->set_id_generator([this]() { return sw_atomic_long_fetch_add(message_bus_msg_id, 1); });
    size_t ipc_max_size;
#ifndef __linux__
    ipc_max_size = SW_IPC_MAX_SIZE;
#else
    int bufsize;
    /**
     * Get the maximum ipc[unix socket with dgram] transmission length
     */
    if (workers[0].pipe_master->get_option(SOL_SOCKET, SO_SNDBUF, &bufsize) != 0) {
        bufsize = SW_IPC_MAX_SIZE;
    }
    ipc_max_size = SW_MIN(bufsize, SW_IPC_BUFFER_MAX_SIZE);
#endif
    message_bus->set_buffer_size(ipc_max_size);
    message_bus->alloc_buffer();
    return SW_OK;
}

static int ProcessPool_listen(
    const ProcessPool *pool, SocketType socket_type, const char *address, int port, int backlog) {
    if (pool->ipc_mode != SW_IPC_SOCKET) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_OPERATION_NOT_SUPPORT, "not support, ipc_mode must be SW_IPC_SOCKET");
        return SW_ERR;
    }
    if (pool->stream_info_->socket) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_WRONG_OPERATION, "the process pool is already listening");
        return SW_ERR;
    }
    char *_address = sw_strdup(address);
    if (_address == nullptr) {
        return SW_ERR;
    }
    auto _socket = make_server_socket(socket_type, address, port, backlog);
    if (!_socket) {
        sw_free(_address);
        return SW_ERR;
    }
    pool->stream_info_->socket_address = _address;
    pool->stream_info_->socket_port = port;
    pool->stream_info_->socket = _socket;
    return SW_OK;
}

int ProcessPool::listen(const char *socket_file, int backlog) const {
    return ProcessPool_listen(this, SW_SOCK_UNIX_STREAM, socket_file, 0, backlog);
}

int ProcessPool::listen(const char *host, int port, int backlog) const {
    return ProcessPool_listen(this, SW_SOCK_TCP, host, port, backlog);
}

void ProcessPool::set_protocol(swProtocolType _protocol_type) {
    switch (_protocol_type) {
    case SW_PROTOCOL_TASK:
        main_loop = run_with_task_protocol;
        break;
    case SW_PROTOCOL_STREAM:
        main_loop = run_with_stream_protocol;
        break;
    case SW_PROTOCOL_MESSAGE:
        main_loop = run_with_message_protocol;
        break;
    default:
        abort();
        break;
    }
    protocol_type_ = _protocol_type;
}

int ProcessPool::start_check() {
    if (ipc_mode == SW_IPC_SOCKET && (stream_info_ == nullptr || stream_info_->socket == nullptr)) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_WRONG_OPERATION, "must first listen to an tcp port");
        return SW_ERR;
    }

    running = started = true;
    master_pid = getpid();
    swoole_set_worker_type(SW_MASTER);

    if (async) {
        main_loop = run_async;
    }

    SW_LOOP_N(worker_num) {
        workers[i].pool = this;
        workers[i].id = start_id + i;
        workers[i].type = type;
        if (workers[i].pipe_worker) {
            workers[i].pipe_worker->buffer_size = UINT_MAX;
        }
        if (workers[i].pipe_master) {
            workers[i].pipe_master->buffer_size = UINT_MAX;
        }
    }

    return SW_OK;
}

/**
 * start workers
 */
int ProcessPool::start() {
    if (start_check() < 0) {
        return SW_ERR;
    }

    if (onStart) {
        onStart(this);
    }

    // onStart may stop the pool before any worker exists (including PHP UnwindExit).
    for (uint32_t i = 0; i < worker_num && running; i++) {
        if (spawn(&(workers[i])) < 0) {
            return SW_ERR;
        }
    }

    return SW_OK;
}

int ProcessPool::schedule() {
    // schedule by system message queue
    if (schedule_by_sysvmsg) {
        return 0;
    }

    uint32_t target_worker_id = 0;
    uint8_t found = 0;

    for (uint32_t i = 0; i < worker_num + 1; i++) {
        target_worker_id = sw_atomic_fetch_add(&round_id, 1) % worker_num;
        if (workers[target_worker_id].is_idle()) {
            found = 1;
            break;
        }
    }
    if (found == 0) {
        scheduler_warning = 1;
    }
    return target_worker_id;
}

int ProcessPool::response(const char *data, uint32_t length) const {
    if (data == nullptr || length == 0 || stream_info_ == nullptr || stream_info_->last_connection == nullptr ||
        stream_info_->response_buffer == nullptr) {
        swoole_set_last_error(SW_ERROR_INVALID_PARAMS);
        return SW_ERR;
    }
    stream_info_->response_buffer->append(data, length);
    return SW_OK;
}

bool ProcessPool::send_message(WorkerId worker_id, const char *message, size_t l_message) const {
    if (!is_worker_id_valid(worker_id)) {
        swoole_set_last_error(SW_ERROR_INVALID_PARAMS);
        return false;
    }

    Worker *worker = get_worker(worker_id);
    if (message_bus) {
        SendData _task{};
        _task.info.reactor_id = swoole_get_worker_id();
        _task.info.len = l_message;
        _task.data = message;
        return message_bus->write(worker->pipe_master, &_task);
    } else {
        return worker->pipe_master->send_async(message, l_message);
    }
}

int ProcessPool::push_message(const EventData *msg) const {
    if (message_box->push(msg, msg->size()) < 0) {
        return SW_ERR;
    }
    return swoole_kill(master_pid, SIGIO);
}

int ProcessPool::push_message(uint8_t _type, const void *data, size_t length) const {
    if (!message_box) {
        return SW_ERR;
    }

    EventData msg;
    if (sw_unlikely((data == nullptr && length > 0) || length > sizeof(msg.data))) {
        swoole_set_last_error(SW_ERROR_INVALID_PARAMS);
        return SW_ERR;
    }

    msg.info = {};
    msg.info.type = _type;
    msg.info.len = length;
    if (length > 0) {
        memcpy(msg.data, data, length);
    }

    return push_message(&msg);
}

int ProcessPool::pop_message(void *data, size_t size) const {
    if (!message_box) {
        return SW_ERR;
    }
    return message_box->pop(data, size);
}

swResultCode ProcessPool::dispatch(EventData *data, int *dst_worker_id) {
    if (use_socket) {
        Stream *stream = Stream::create(stream_info_->socket_address, 0, SW_SOCK_UNIX_STREAM);
        if (!stream) {
            return SW_ERR;
        }
        stream->response = nullptr;
        if (stream->send(reinterpret_cast<char *>(data), data->size()) < 0) {
            stream->cancel = true;
            delete stream;
            return SW_ERR;
        }
        return SW_OK;
    }

    if (*dst_worker_id < 0) {
        *dst_worker_id = schedule();
    }

    *dst_worker_id += start_id;
    Worker *worker = get_worker(*dst_worker_id);

    if (worker->send_pipe_message(data, data->size(), SW_PIPE_MASTER | SW_PIPE_NONBLOCK) < 0) {
        swoole_warning("send %d bytes to worker#%d failed", data->size(), *dst_worker_id);
        return SW_ERR;
    }

    return SW_OK;
}

swResultCode ProcessPool::dispatch_sync(const char *data, uint32_t len) const {
    assert(use_socket);

    network::Client client(stream_info_->socket->socket_type, false);
    if (!client.ready()) {
        return SW_ERR;
    }
    if (client.connect(stream_info_->socket_address, stream_info_->socket_port, -1, 0) < 0) {
        return SW_ERR;
    }
    uint32_t packed_len = htonl(len);
    if (client.send((char *) &packed_len, 4, 0) < 0) {
        return SW_ERR;
    }
    if (client.send(data, len, 0) < 0) {
        return SW_ERR;
    }
    client.close();
    return SW_OK;
}

swResultCode ProcessPool::dispatch_sync(EventData *data, int *dst_worker_id) {
    if (use_socket) {
        return dispatch_sync(reinterpret_cast<char *>(data), data->size());
    }

    if (*dst_worker_id < 0) {
        *dst_worker_id = schedule();
    }

    *dst_worker_id += start_id;
    Worker *worker = get_worker(*dst_worker_id);

    if (worker->send_pipe_message(data, data->size(), SW_PIPE_MASTER) < 0) {
        swoole_warning("send %d bytes to worker#%d failed", data->size(), *dst_worker_id);
        return SW_ERR;
    }
    return SW_OK;
}

bool ProcessPool::reload() {
    if (reload_task) {
        return false;
    }
    if (onBeforeReload) {
        onBeforeReload(this);
    }
    reload_task = new ReloadTask();
    reload_count++;
    reload_init = true;
    reload_last_time = ::time(nullptr);
    return true;
}

void ProcessPool::stop(Worker *worker) {
    worker->shutdown();

    if (!swoole_event_is_available()) {
        return;
    }

    auto reactor = sw_reactor();
    if (worker->pipe_worker && !worker->pipe_worker->removed) {
        swoole_event_del(worker->pipe_worker);
    }

    if (onWorkerExit) {
        reactor->set_end_callback(Reactor::PRIORITY_TRY_EXIT, [this, worker](Reactor *reactor) {
            onWorkerExit(this, worker);
            if (reactor->if_exit()) {
                reactor->running = false;
            }
        });
    }
}

void ProcessPool::reopen_logger() {
    sw_logger()->reopen();

    if (is_master()) {
        kill_all_workers(SIGWINCH);
    }
}

void ProcessPool::kill_all_workers(int signo) {
    // reopen_logger() can run from a signal handler before start() has spawned every worker.
    // Unspawned slots still hold pid 0, and kill(0, ...) would signal the whole process group.
    SW_LOOP_N(worker_num) {
        if (workers[i].pid > 0) {
            swoole_kill(workers[i].pid, signo);
        }
    }
}

bool ProcessPool::shutdown() {
    if (is_master()) {
        running = false;
        return true;
    } else {
        return swoole_kill(master_pid, SIGTERM) == 0;
    }
}

pid_t ProcessPool::spawn(Worker *worker) {
    map_->erase(worker->pid);
    pid_t pid = swoole_fork(0);
    int ret_code = 0;

    if (pid == 0) {
        worker->init();
        worker->pid = getpid();
        swoole_set_worker_type(SW_WORKER);
        swoole_set_worker_id(worker->id);
        swoole_set_worker_pid(worker->pid);
        SwooleWG.worker = worker;
        if (async) {
            if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) < 0) {
                exit(254);
            }
            sw_reactor()->ptr = this;
        }
        if (onWorkerStart != nullptr) {
            onWorkerStart(this, worker);
        }
        if (main_loop) {
            ret_code = main_loop(this, worker);
        }
        if (onWorkerStop != nullptr) {
            onWorkerStop(this, worker);
        }
        // Give language bindings a chance to return to their VM after the native loop has stopped.
        // The exit below remains the final fallback, including when the binding has already shut down.
        swoole_call_hook(SW_GLOBAL_HOOK_BEFORE_CHILD_PROCESS_EXIT, nullptr);
        exit(ret_code);
    } else {
        worker->pid = pid;
        worker->start_time = ::time(nullptr);
        // insert new process
        map_->emplace(std::make_pair(pid, worker));
    }

    return pid;
}

void ProcessPool::set_max_request(uint32_t _max_request, uint32_t _max_request_grace) {
    max_request = _max_request;
    max_request_grace = _max_request_grace;
}

bool ProcessPool::is_worker_running(Worker *worker) const {
    return running && !worker->is_shutdown() && !worker->has_exceeded_max_request();
}

void ProcessPool::at_worker_enter(Worker *worker) const {
    if (worker->pipe_worker) {
        worker->pipe_worker->dont_restart = 1;
    }
    if (ipc_mode == SW_IPC_UNIXSOCK) {
        if (swoole_timer_is_available()) {
            sw_timer()->reinit(true);
        } else {
            swoole_timer_create(true);
        }
    }
}

void ProcessPool::at_worker_exit(Worker *worker) {
    if (swoole_timer_is_available()) {
        swoole_timer_free();
    }
}

int ProcessPool::run_with_task_protocol(ProcessPool *pool, Worker *worker) {
    struct {
        long mtype;
        EventData buf;
    } out{};

    ssize_t n = 0;

    out.buf.info.server_fd = worker->id;

    pool->at_worker_enter(worker);
    while (pool->is_worker_running(worker)) {
        /**
         * fetch task
         */
        if (pool->use_msgqueue) {
            // msgrcv() overwrites the selector with the received message type.
            out.mtype = pool->schedule_by_sysvmsg ? 0 : worker->id + 1;
            n = pool->queue->pop((QueueNode *) &out, sizeof(out.buf));
            if (n < 0 && catch_system_error(errno) == SW_ERROR) {
                swoole_sys_warning("[Worker#%d] msgrcv(%d) failed", worker->id, pool->queue->get_id());
                break;
            }
        } else if (pool->use_socket) {
            Socket *conn = pool->stream_info_->socket->accept();
            if (conn == nullptr) {
                if (catch_system_error(errno) == SW_ERROR) {
                    swoole_sys_warning(
                        "[Worker#%d] accept(%d) failed", worker->id, pool->stream_info_->socket->get_fd());
                    break;
                } else {
                    goto _end;
                }
            }
            // The worker serves one connection at a time, a silent client must not hold it forever.
            conn->set_timeout(SW_PROCESS_POOL_STREAM_RECV_TIMEOUT, SW_TIMEOUT_READ);
            n = Stream::recv_sync(conn, &out.buf, sizeof(out.buf));
            if (n <= 0) {
                conn->free();
                goto _end;
            }
            pool->stream_info_->last_connection = conn;
        } else {
            worker->pipe_worker->set_timeout(msec2sec(swoole_timer_get_next_msec()), SW_TIMEOUT_READ);
            n = worker->pipe_worker->read_sync(&out.buf, sizeof(out.buf));
            if (n < 0 && catch_system_error(errno) == SW_ERROR) {
                swoole_sys_warning("[Worker#%d] read(%d) failed", worker->id, worker->pipe_worker->fd);
                break;
            }
        }

        if (n < 0) {
            goto _end;
        }
        do {
            uint64_t packet_size = sizeof(out.buf.info) + (uint64_t) out.buf.info.len;
            if ((uint64_t) n != packet_size ||
                ((out.buf.info.ext_flags & SW_TASK_TMPFILE) && out.buf.info.len != sizeof(PacketTask))) {
                swoole_error_log(SW_LOG_WARNING,
                                 SW_ERROR_PROTOCOL_ERROR,
                                 "[Worker#%d] bad task packet, received data length[%zd], packet length[%" PRIu64 "]",
                                 worker->id,
                                 n,
                                 packet_size);
            } else if (pool->onTask(pool, worker, &out.buf) < 0) {
                swoole_warning("[Worker#%d] the execution of task#%" PRId64 " has failed",
                               worker->id,
                               pool->get_task_id(&out.buf));
            }
        } while (0);
        if (pool->use_socket && pool->stream_info_->last_connection) {
            int _end = 0;
            pool->stream_info_->last_connection->send_sync((void *) &_end, sizeof(_end));
            pool->stream_info_->last_connection->free();
            pool->stream_info_->last_connection = nullptr;
        }

    _end:
        worker_end_callback();
    }
    pool->at_worker_exit(worker);

    return SW_OK;
}

int ProcessPool::recv_packet(Reactor *reactor, Event *event) {
    auto *pool = static_cast<ProcessPool *>(reactor->ptr);
    ssize_t n = event->socket->read(pool->packet_buffer, pool->max_packet_size_);
    if (sw_unlikely(n < 0)) {
        if (errno != EINTR && errno != EAGAIN) {
            swoole_sys_warning("failed to read(%d) pipe", event->fd);
            return on_pipe_error(reactor, event);
        }
        return SW_OK;
    }
    RecvData msg{};
    msg.info.reactor_id = -1;
    msg.info.len = n;
    msg.data = pool->packet_buffer;
    pool->onMessage(pool, &msg);
    return SW_OK;
}

/**
 * The pipe is the only channel between this worker and the master. Once it is broken the worker can never receive
 * a message again, so stop watching it and leave, so that the master starts a replacement.
 */
int ProcessPool::on_pipe_error(Reactor *reactor, Event *event) {
    auto *pool = static_cast<ProcessPool *>(reactor->ptr);
    if (!event->socket->removed) {
        reactor->del(event->socket);
    }
    auto *worker = sw_worker();
    if (sw_unlikely(!worker || !pool->is_worker_running(worker))) {
        return SW_OK;
    }
    swoole_error_log(SW_LOG_WARNING,
                     SW_ERROR_SERVER_WORKER_ABNORMAL_PIPE_DATA,
                     "[Worker#%d] the pipe#%d to the master is broken, the worker will exit",
                     worker->id,
                     event->fd);
    pool->stop(worker);
    if (reactor->if_exit()) {
        reactor->running = false;
    }
    return SW_OK;
}

int ProcessPool::recv_message(Reactor *reactor, Event *event) {
    auto *pool = static_cast<ProcessPool *>(reactor->ptr);
    const auto rv = pool->message_bus->read(event->socket);
    if (sw_unlikely(rv < 0)) {
        return on_pipe_error(reactor, event);
    } else if (rv == 0) {
        return SW_OK;
    }
    auto pipe_buffer = pool->message_bus->get_buffer();
    auto packet = pool->message_bus->get_packet();
    RecvData msg;
    msg.info = pipe_buffer->info;
    msg.info.len = packet.length;
    msg.data = packet.data;
    pool->onMessage(pool, &msg);
    pool->message_bus->pop();
    return SW_OK;
}

int ProcessPool::run_async(ProcessPool *pool, Worker *worker) {
    if (pool->ipc_mode == SW_IPC_UNIXSOCK && pool->onMessage) {
        swoole_event_add(worker->pipe_worker, SW_EVENT_READ);
        if (pool->message_bus) {
            swoole_event_set_handler(SW_FD_PIPE, SW_EVENT_READ, recv_message);
        } else {
            pool->packet_buffer = new char[pool->max_packet_size_];
            if (pool->stream_info_) {
                pool->stream_info_->response_buffer = new String(SW_BUFFER_SIZE_STD);
            }
            swoole_event_set_handler(SW_FD_PIPE, SW_EVENT_READ, recv_packet);
        }
        swoole_event_set_handler(SW_FD_PIPE, SW_EVENT_ERROR, on_pipe_error);
    }
    return swoole_event_wait();
}

int ProcessPool::run_with_stream_protocol(ProcessPool *pool, Worker *worker) {
    ssize_t n;
    RecvData msg{};
    msg.info.reactor_id = -1;

    QueueNode *outbuf = nullptr;
    if (pool->use_msgqueue) {
        // msgrcv() also writes the message type prefix before the payload.
        pool->packet_buffer = new char[offsetof(QueueNode, mdata) + pool->max_packet_size_];
        outbuf = reinterpret_cast<QueueNode *>(pool->packet_buffer);
    } else {
        pool->packet_buffer = new char[pool->max_packet_size_];
    }
    if (pool->stream_info_) {
        pool->stream_info_->response_buffer = new String(SW_BUFFER_SIZE_STD);
    }

    pool->at_worker_enter(worker);
    while (pool->is_worker_running(worker)) {
        /**
         * fetch task
         */
        if (pool->use_msgqueue) {
            outbuf->mtype = 0;
            n = pool->queue->pop(outbuf, pool->max_packet_size_);
            /**
             * A fatal error has occurred; the message queue is no longer available, and the loop must be exited.
             */
            if (n < 0) {
                if (catch_system_error(errno) == SW_ERROR) {
                    swoole_sys_warning("[Worker#%d] msgrcv(%d) failed", worker->id, pool->queue->get_id());
                    break;
                }
                goto _end;
            }
            swoole_trace_log(SW_TRACE_WORKER, "pop from MsgQ#%d %lu bytes", pool->queue->get_id(), (ulong_t) n);
            msg.data = outbuf->mdata;
        } else if (pool->use_socket) {
            Socket *conn = pool->stream_info_->socket->accept();
            if (conn == nullptr) {
                if (catch_system_error(errno) == SW_ERROR) {
                    swoole_sys_warning(
                        "[Worker#%d] accept(%d) failed", worker->id, pool->stream_info_->socket->get_fd());
                    break;
                } else {
                    goto _end;
                }
            }
            uint32_t packet_len = 0;
            if (conn->recv_sync(&packet_len, sizeof(packet_len), MSG_WAITALL) != (ssize_t) sizeof(packet_len)) {
                goto _close;
            }
            n = ntohl(packet_len);
            /**
             * Errors occurring during client connections do not affect subsequent requests,
             * they continue after closure.
             */
            if (n <= 0) {
                goto _close;
            } else if (n > pool->max_packet_size_) {
                goto _close;
            }
            if (conn->recv_sync(pool->packet_buffer, n, MSG_WAITALL) != n) {
            _close:
                conn->free();
                goto _end;
            }
            msg.data = pool->packet_buffer;
            pool->stream_info_->last_connection = conn;
        } else {
            worker->pipe_worker->set_timeout(msec2sec(swoole_timer_get_next_msec()), SW_TIMEOUT_READ);
            n = worker->pipe_worker->read_sync(pool->packet_buffer, pool->max_packet_size_);
            if (n < 0 && catch_system_error(errno) == SW_ERROR) {
                swoole_sys_warning("[Worker#%d] read(%d) failed", worker->id, worker->pipe_worker->fd);
                break;
            }
            msg.data = pool->packet_buffer;
        }

        if (n < 0) {
            goto _end;
        }

        msg.info.len = n;
        pool->onMessage(pool, &msg);

        if (pool->use_socket && pool->stream_info_->last_connection) {
            String *resp_buf = pool->stream_info_->response_buffer;
            if (resp_buf && resp_buf->length > 0) {
                int _l = htonl(resp_buf->length);
                pool->stream_info_->last_connection->send_sync(&_l, sizeof(_l));
                pool->stream_info_->last_connection->send_sync(resp_buf->str, resp_buf->length);
                resp_buf->clear();
            }
            pool->stream_info_->last_connection->free();
            pool->stream_info_->last_connection = nullptr;
        }

    _end:
        worker_end_callback();
    }
    pool->at_worker_exit(worker);

    return SW_OK;
}

int ProcessPool::run_with_message_protocol(ProcessPool *pool, Worker *worker) {
    if (pool->ipc_mode != SW_IPC_UNIXSOCK) {
        swoole_error_log(
            SW_LOG_WARNING, SW_ERROR_OPERATION_NOT_SUPPORT, "not support, ipc_mode must be SW_IPC_UNIXSOCK");
        return SW_ERR;
    }

    auto fn = [&]() -> ReturnCode {
        while (true) {
            const auto wait_ms = std::min<int64_t>(swoole_timer_get_next_msec(), INT_MAX);
            if (worker->pipe_worker->wait_event(static_cast<int>(wait_ms), SW_EVENT_READ) < 0) {
                return catch_system_error(errno);
            }
            auto rv = pool->message_bus->read(worker->pipe_worker);
            if (rv < 0) {
                return errno == EINTR ? SW_CONTINUE : SW_ERROR;
            } else if (rv > 0) {
                auto pipe_buffer = pool->message_bus->get_buffer();
                auto packet = pool->message_bus->get_packet();
                RecvData msg;
                msg.info = pipe_buffer->info;
                msg.info.len = packet.length;
                msg.data = packet.data;
                pool->onMessage(pool, &msg);
                pool->message_bus->pop();
                return SW_READY;
            }
        }
    };

    if (pool->message_bus == nullptr) {
        pool->create_message_bus();
    }

    pool->at_worker_enter(worker);
    while (pool->is_worker_running(worker)) {
        switch (fn()) {
        case SW_CONTINUE:
        case SW_READY:
            worker_end_callback();
            break;
        case SW_ERROR:
        default:
            swoole_sys_warning("[Worker #%d]failed to read data from pipe", worker->id);
            worker->shutdown();
            break;
        }
    }
    pool->at_worker_exit(worker);

    return SW_OK;
}

void ProcessPool::add_worker(Worker *worker) const {
    map_->emplace(worker->pid, worker);
}

bool ProcessPool::del_worker(const Worker *worker) const {
    return map_->erase(worker->pid) > 0;
}

Worker *ProcessPool::get_worker_by_pid(pid_t pid) const {
    const auto iter = map_->find(pid);
    if (iter == map_->end()) {
        return nullptr;
    }
    return iter->second;
}

void ProcessPool::set_type(int _type) {
    type = _type;
    for (uint32_t i = 0; i < worker_num; i++) {
        workers[i].type = type;
    }
}

void ProcessPool::set_start_id(int _start_id) {
    start_id = _start_id;
    for (uint32_t i = 0; i < worker_num; i++) {
        workers[i].id = start_id + i;
    }
}

bool ProcessPool::wait_detached_worker(std::unordered_set<pid_t> &detached_workers, pid_t pid) {
    auto iter = detached_workers.find(pid);
    if (iter == detached_workers.end()) {
        swoole_warning("received an exit signal from an unknown child process[pid=%d]", pid);
        return false;
    }
    detached_workers.erase(iter);
    return true;
}

bool ProcessPool::detach() {
    if (!running || !message_box) {
        return false;
    }

    auto worker = SwooleWG.worker;
    worker->shutdown();
    if (async) {
        swoole_event_del(worker->pipe_worker);
    }

    WorkerStopMessage msg;
    msg.pid = worker->pid;
    msg.worker_id = worker->id;
    if (push_message(SW_WORKER_MESSAGE_STOP, &msg, sizeof(msg)) < 0) {
        return false;
    }

    running = false;

    return true;
}

int ProcessPool::wait() {
    std::unordered_set<pid_t> detached_workers;

    while (running) {
        ExitStatus exit_status = wait_process([this] { return running && !reload_init && !read_message; });
        const auto wait_error = errno;

        swoole_signal_dispatch();

        SwooleG.signal_alarm = false;
        if (sw_timer()) {
            sw_timer()->select();
        }

        if (read_message) {
            read_message = false;
            EventData msg;
            while (pop_message(&msg, sizeof(msg)) > 0) {
                if (!running) {
                    continue;
                }
                if (msg.info.type != SW_WORKER_MESSAGE_STOP && onWorkerMessage) {
                    onWorkerMessage(this, &msg);
                    continue;
                }
                WorkerStopMessage worker_stop_msg;
                memcpy(&worker_stop_msg, msg.data, sizeof(worker_stop_msg));
                Worker *exit_worker = get_worker_by_pid(worker_stop_msg.pid);
                if (exit_worker == nullptr) {
                    continue;
                }
                spawn(exit_worker);
                detached_workers.insert(worker_stop_msg.pid);
                map_->erase(worker_stop_msg.pid);
                if (reload_task) {
                    reload_task->remove(worker_stop_msg.pid);
                }
            }
        }

        if (!running) {
            // wait_process() may have reaped this worker before dispatching the shutdown signal.
            if (auto *worker = get_worker_by_pid(exit_status.get_pid())) {
                map_->erase(exit_status.get_pid());
                worker->pid = 0;
            }
            break;
        }
        if (exit_status.get_pid() < 0) {
            if (!reload_task) {
                if (wait_error > 0 && wait_error != EINTR) {
                    swoole_sys_warning("wait() failed");
                }
                continue;
            }
        }

        if (running) {
            if (reload_init) {
                reload_init = false;
                reload_task->add_workers(workers, worker_num);
                if (max_wait_time) {
                    reload_task->add_timeout_killer(max_wait_time);
                }
            }

            if (exit_status.get_pid() > 0) {
                Worker *exit_worker = get_worker_by_pid(exit_status.get_pid());
                if (exit_worker == nullptr) {
                    if (onWorkerNotFound) {
                        onWorkerNotFound(this, exit_status);
                    } else {
                        wait_detached_worker(detached_workers, exit_status.get_pid());
                    }
                } else {
                    if (!exit_status.is_normal_exit()) {
                        exit_worker->report_error(exit_status);
                        if (onWorkerError) {
                            onWorkerError(this, exit_worker, exit_status);
                        }
                    }

                    // A worker that keeps failing right after its start would otherwise be forked in a tight loop.
                    // The sleep is cut short by a signal, which is then dispatched by the next iteration.
                    const bool failed = !exit_status.is_normal_exit() || exit_status.get_code() != 0;
                    const bool crashed_at_start = failed && ::time(nullptr) - exit_worker->start_time < 1;
                    if (crashed_at_start && running) {
                        sleep(1);
                        swoole_signal_dispatch();
                    }

                    // onWorkerError may have requested termination; never fork a replacement then.
                    if (running) {
                        spawn(exit_worker);
                    } else {
                        exit_worker->pid = 0;
                    }
                    map_->erase(exit_status.get_pid());
                }
                if (reload_task) {
                    reload_task->remove(exit_status.get_pid());
                }
            }
        }

        // Reload may be requested by a signal or callback after the initialization phase.
        // Do not finish an empty task before its worker snapshot has been populated.
        if (reload_task && !reload_init) {
            if (reload_task->is_completed()) {
                delete reload_task;
                reload_task = nullptr;
                if (onAfterReload) {
                    onAfterReload(this);
                }
            } else {
                reload_task->kill_one();
            }
        }
    }

    uint32_t i;
    int status;
    Worker *worker;
    running = false;

    delete reload_task;
    reload_task = nullptr;

    if (onShutdown) {
        onShutdown(this);
    }

    // onStart may terminate before spawning workers. PID 0 would signal our entire process group.
    // concurrent kill
    for (i = 0; i < worker_num; i++) {
        worker = &workers[i];
        if (worker->pid <= 0) {
            continue;
        }
        if (swoole_kill(worker->pid, SIGTERM) < 0) {
            swoole_sys_warning("kill(%d, SIGTERM) failed", worker->pid);
            continue;
        }
    }
    TimerNode *shutdown_timer = nullptr;
    ON_SCOPE_EXIT {
        if (shutdown_timer) {
            swoole_timer_del(shutdown_timer);
        }
    };
    if (max_wait_time) {
        shutdown_timer =
            swoole_timer_add(sec2msec(max_wait_time), false, [this, &shutdown_timer](Timer *, TimerNode *) {
                shutdown_timer = nullptr;
                kill_all_workers();
            });
    }
    for (i = 0; i < worker_num; i++) {
        worker = &workers[i];
        if (worker->pid <= 0) {
            continue;
        }
        if (swoole_waitpid(worker->pid, &status, 0) < 0) {
            swoole_sys_warning("waitpid(%d) failed", worker->pid);
        }
    }
    started = false;

    return SW_OK;
}

void ProcessPool::destroy() {
    if (pipes) {
        delete pipes;
        pipes = nullptr;
    }

    if (queue) {
        delete queue;
        queue = nullptr;
    }

    if (stream_info_) {
        if (stream_info_->socket && stream_info_->socket->socket_type == SW_SOCK_UNIX_STREAM) {
            stream_info_->socket->unlink_unix_path();
        }
        if (stream_info_->socket_address) {
            sw_free(stream_info_->socket_address);
            stream_info_->socket_address = nullptr;
        }
        if (stream_info_->socket) {
            stream_info_->socket->free();
            stream_info_->socket = nullptr;
        }
        delete stream_info_->response_buffer;
        delete stream_info_;
        stream_info_ = nullptr;
    }

    if (packet_buffer) {
        delete[] packet_buffer;
        packet_buffer = nullptr;
    }

    if (map_) {
        delete map_;
        map_ = nullptr;
    }

    if (message_box) {
        message_box->destroy();
        message_box = nullptr;
    }

    if (message_bus) {
        delete message_bus;
        message_bus = nullptr;
    }
    if (message_bus_msg_id) {
        sw_mem_pool()->free((void *) message_bus_msg_id);
        message_bus_msg_id = nullptr;
    }

    sw_mem_pool()->free(workers);
}

void Worker::init() {
    SwooleWG.retired_worker = nullptr;
    SwooleWG.running = true;
    SwooleWG.shutdown = false;
    SwooleWG.exit_time_msec = 0;
    start_time = ::time(nullptr);
    request_count = 0;
    set_status_to_idle();
}

void Worker::set_max_request(uint32_t max_request, uint32_t max_request_grace) {
    if (max_request > 0 && max_request_grace > 0) {
        max_request += swoole_system_random(1, max_request_grace);
    }
    SwooleWG.max_request = max_request;
}

bool Worker::has_exceeded_max_request() const {
    return SwooleWG.max_request > 0 && !is_retired_current_worker() && request_count >= SwooleWG.max_request;
}

void Worker::shutdown() {
    if (sw_unlikely(is_retired_current_worker())) {
        return;
    }
    if (!SwooleWG.shutdown) {
        SwooleWG.exit_time_msec = time<std::chrono::milliseconds>(true);
    }
    status = SW_WORKER_EXIT;
    if (this == SwooleWG.worker) {
        SwooleWG.retired_worker = this;
    }
    SwooleWG.shutdown = true;
}

bool Worker::is_shutdown() {
    return SwooleWG.shutdown;
}

bool Worker::is_running() {
    return SwooleWG.running;
}

ssize_t Worker::send_pipe_message(const void *buf, size_t n, int flags) const {
    Socket *pipe_sock;

    if (flags & SW_PIPE_MASTER) {
        pipe_sock = pipe_master;
    } else {
        pipe_sock = pipe_worker;
    }

    // message-queue
    if (pool->use_msgqueue) {
        struct {
            long mtype;
            EventData buf;
        } msg;

        msg.mtype = id + 1;
        memcpy(&msg.buf, buf, n);

        swoole_trace_log(SW_TRACE_WORKER, "push to MsgQ#%d %lu bytes", pool->queue->get_id(), (ulong_t) n);

        return pool->queue->push((QueueNode *) &msg, n) ? n : -1;
    }

    if ((flags & SW_PIPE_NONBLOCK) && swoole_event_is_available()) {
        return swoole_event_write(pipe_sock, buf, n);
    } else {
        return pipe_sock->send_sync(buf, n);
    }
}

void Worker::report_error(const ExitStatus &exit_status) const {
    swoole_warning("worker(pid=%d, id=%d) abnormal exit, status=%d, signal=%d"
                   "%s",
                   exit_status.get_pid(),
                   id,
                   exit_status.get_code(),
                   exit_status.get_signal(),
                   exit_status.get_signal() == SIGSEGV ? SwooleG.bug_report_message.c_str() : "");
}

void ReloadTask::add_workers(Worker *list, size_t n) {
    SW_LOOP_N(n) {
        if (list[i].pid <= 0) {
            swoole_warning("skip invalid worker(pid=%d, id=%d) for reload", list[i].pid, list[i].id);
            continue;
        }
        workers[list[i].pid] = &list[i];
        kill_queue.push(list[i].pid);
    }
}

void ReloadTask::add_timeout_killer(int timeout) {
    this->timeout = timeout;
    if (current_pid == 0 || timer != nullptr) {
        return;
    }
    timer = swoole_timer_add(sec2msec(timeout), false, [this](Timer *, TimerNode *) {
        timer = nullptr;
        auto iter = workers.find(current_pid);
        if (iter == workers.end()) {
            return;
        }
        if (swoole_kill(current_pid, SIGKILL) < 0) {
            swoole_sys_warning("failed to kill(%d, SIGKILL) worker#[%d]", current_pid, iter->second->id);
        } else {
            swoole_warning("force kill worker process(pid=%d, id=%d)", current_pid, iter->second->id);
        }
    });
}

bool ReloadTask::remove(pid_t pid) {
    auto iter = workers.find(pid);
    if (iter != workers.end()) {
        if (pid == current_pid) {
            current_pid = 0;
            if (timer) {
                swoole_timer_del(timer);
                timer = nullptr;
            }
        }
        workers.erase(iter);
        return true;
    } else {
        return false;
    }
}

ReloadTask::~ReloadTask() {
    if (timer) {
        swoole_timer_del(timer);
        timer = nullptr;
    }
}

void ReloadTask::kill_all(int signal_number) {
    for (auto iter = workers.begin(); iter != workers.end();) {
        if (swoole_kill(iter->first, signal_number) < 0) {
            if (errno == ECHILD || errno == ESRCH) {
                iter = workers.erase(iter);
                continue;
            }
            swoole_sys_warning("failed to kill(%d, %d) worker#[%d]", iter->first, signal_number, iter->second->id);
        } else if (signal_number == SIGKILL) {
            swoole_warning("force kill worker process(pid=%d, id=%d)", iter->first, iter->second->id);
        }
        iter++;
    }

    clear_queue();
}

void ReloadTask::kill_one(int signal_number) {
    // Wait for the current PID to be reaped or detached; unrelated wakeups must not advance a reload.
    if (current_pid != 0) {
        return;
    }
    while (!kill_queue.empty()) {
        auto pid = kill_queue.front();
        kill_queue.pop();
        auto iter = workers.find(pid);
        if (iter == workers.end()) {
            continue;
        }
        if (swoole_kill(pid, signal_number) < 0) {
            if (errno == ECHILD || errno == ESRCH) {
                workers.erase(iter);
                continue;
            }
            swoole_sys_warning("kill(%d, %d) [%d] failed", pid, signal_number, iter->second->id);
        }
        current_pid = pid;
        if (timeout > 0) {
            add_timeout_killer(timeout);
        }
        break;
    }
}

void ReloadTask::clear_queue() {
    while (!kill_queue.empty()) {
        kill_queue.pop();
    }
}
}  // namespace swoole

swoole::WorkerId swoole_get_worker_id() {
    return SwooleWG.id;
}

pid_t swoole_get_worker_pid() {
    return SwooleWG.pid;
}

int swoole_get_worker_type() {
    return SwooleWG.type;
}

void swoole_set_worker_id(swoole::WorkerId worker_id) {
    SwooleWG.id = worker_id;
}

void swoole_set_worker_pid(pid_t pid) {
    SwooleWG.pid = pid;
}

void swoole_set_worker_type(int type) {
    SwooleWG.type = type;
}

char swoole_get_worker_symbol() {
    switch (swoole_get_worker_type()) {
    case SW_MASTER:
        return '#';
    case SW_MANAGER:
        return '$';
    case SW_WORKER:
        return '*';
    case SW_TASK_WORKER:
        return '^';
    case SW_USER_WORKER:
        return '@';
    default:
        return '%';
    }
}
