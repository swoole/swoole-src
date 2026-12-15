/*
 +----------------------------------------------------------------------+
 | Swoole                                                               |
 +----------------------------------------------------------------------+
 | Copyright (c) 2012-2015 The Swoole Group                             |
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

#include "swoole_message_bus.h"
#include "swoole_process_pool.h"

#include <cassert>

using swoole::network::Address;
using swoole::network::Socket;

namespace swoole {

PacketPtr MessageBus::get_packet() const {
    PacketPtr pkt;
    if (buffer_->info.flags & SW_EVENT_DATA_PTR) {
        memcpy(&pkt, buffer_->data, sizeof(pkt));
    } else if (buffer_->info.flags & SW_EVENT_DATA_OBJ_PTR) {
        String *object;
        memcpy(&object, buffer_->data, sizeof(object));
        pkt.data = object->str;
        pkt.length = object->length;
    } else {
        pkt.data = buffer_->data;
        pkt.length = buffer_->info.len;
    }

    return pkt;
}

void MessageBus::alloc_buffer() {
    if (buffer_ != nullptr) {
        return;
    }
    // The buffer is only used internally, it does not depend on the allocator set by set_allocator().
    // The allocator is used for the strings in packet_pool_, which may be moved to PHP.
    buffer_ = reinterpret_cast<PipeBuffer *>(new char[buffer_size_]);
    sw_memset_zero(&buffer_->info, sizeof(buffer_->info));
}

void MessageBus::pass(const SendData *task) const {
    memcpy(&buffer_->info, &task->info, sizeof(buffer_->info));
    if (task->info.len > 0) {
        buffer_->info.flags |= SW_EVENT_DATA_PTR;
        PacketPtr pkt{task->info.len, (char *) task->data};
        buffer_->info.len = sizeof(pkt);
        memcpy(buffer_->data, &pkt, sizeof(pkt));
    }
}

char *MessageBus::move_packet() {
    // Unchunked datagrams have no detachable payload, even if a pending message has ID zero.
    if (!buffer_->is_chunked()) {
        return nullptr;
    }
    if (buffer_->is_single_chunk()) {
        // The caller now owns the allocation. Leave the wrapper in place until pop() resets it.
        char *data = single_packet_.str;
        single_packet_.str = nullptr;
        return data;
    }
    uint64_t msg_id = buffer_->info.msg_id;
    auto iter = packet_pool_.find(msg_id);
    if (iter != packet_pool_.end()) {
        auto str = iter->second.get();
        char *val = str->str;
        str->str = nullptr;
        return val;
    } else {
        return nullptr;
    }
}

String *MessageBus::get_packet_buffer() {
    if (buffer_->is_single_chunk()) {
        // No later chunk needs to find this packet. Skip the map and shared_ptr allocation
        // while keeping readv() able to read directly into the transferable payload.
        single_packet_ = String(buffer_->info.len, allocator_);
        return &single_packet_;
    }
    String *packet_buffer = nullptr;

    auto iter = packet_pool_.find(buffer_->info.msg_id);
    if (iter == packet_pool_.end()) {
        if (!buffer_->is_begin()) {
            return nullptr;
        }
        packet_buffer = make_string(buffer_->info.len, allocator_);
        packet_pool_.emplace(buffer_->info.msg_id, std::shared_ptr<String>(packet_buffer));
    } else {
        packet_buffer = iter->second.get();
    }

    return packet_buffer;
}

ReturnCode MessageBus::prepare_packet(uint16_t &recv_chunk_count, String *packet_buffer) {
    recv_chunk_count++;
    if (!buffer_->is_end()) {
        /**
         * if the reactor thread sends too many chunks to the worker process,
         * the worker process may receive chunks all the time,
         * resulting in the worker process being unable to handle other tasks.
         * in order to make the worker process handle tasks fairly,
         * the maximum number of consecutive chunks received by the worker is limited.
         */
        if (recv_chunk_count >= SW_WORKER_MAX_RECV_CHUNK_COUNT) {
            swoole_trace_log(SW_TRACE_WORKER,
                             "worker#%d receives the chunk data to the maximum[%d], return to event loop",
                             swoole_get_worker_id(),
                             recv_chunk_count);
            return SW_WAIT;
        }
        return SW_CONTINUE;
    } else {
        /**
         * Because we don't want to split the EventData parameters into DataHead and data,
         * we store the value of the worker_buffer pointer in EventData.data.
         * The value of this pointer will be fetched in the Server::get_pipe_packet() function.
         */
        buffer_->info.flags |= SW_EVENT_DATA_OBJ_PTR;
        memcpy(buffer_->data, &packet_buffer, sizeof(packet_buffer));
        swoole_trace("msg_id=%" PRIu64 ", len=%u", buffer_->info.msg_id, buffer_->info.len);

        return SW_READY;
    }
}

/**
 * @return -1: a fatal error has occurred and needs to be terminated
 * @return 0: continue
 * @return >0: success
 */
ssize_t MessageBus::read(Socket *sock) {
    ssize_t recv_n = 0;
    uint16_t recv_chunk_count = 0;
    DataHead *info = &buffer_->info;
    struct iovec buffers[2];

_read_from_pipe:
    recv_n = recv(sock->get_fd(), reinterpret_cast<char *>(info), sizeof(buffer_->info), MSG_PEEK);
    if (recv_n < 0) {
        if (sock->catch_read_error(errno) == SW_WAIT) {
            return SW_OK;
        }
        return SW_ERR;
    } else if (recv_n == 0) {
        swoole_warning("receive data from socket#%d returns 0", sock->get_fd());
        return SW_ERR;
    }

    // The read path assumes a complete DataHead is available after MSG_PEEK.
    // Callers currently rely on pipe/socket semantics that deliver the header atomically.
    if (!buffer_->is_chunked()) {
        return sock->read(buffer_, sizeof(buffer_->info) + buffer_->info.len);
    }

    auto packet_buffer = get_packet_buffer();
    if (packet_buffer == nullptr) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_SERVER_WORKER_ABNORMAL_PIPE_DATA,
                         "abnormal pipeline data, msg_id=%" PRIu64 ", pipe_fd=%d, reactor_id=%d",
                         info->msg_id,
                         sock->get_fd(),
                         info->reactor_id);
        // Read data from the socket buffer and discard it.
        recv(sock->get_fd(), reinterpret_cast<char *>(info), sizeof(buffer_->info), 0);
        return SW_OK;
    }

    size_t remain_len = buffer_->info.len - packet_buffer->length;
    buffers[0].iov_base = info;
    buffers[0].iov_len = sizeof(buffer_->info);
    buffers[1].iov_base = packet_buffer->str + packet_buffer->length;
    buffers[1].iov_len = SW_MIN(buffer_size_ - sizeof(buffer_->info), remain_len);

#ifdef _WIN32
    // Windows: use two separate recv() calls instead of readv
    recv_n = recv(sock->get_fd(), reinterpret_cast<char *>(info), sizeof(buffer_->info), 0);
    if (recv_n > 0 && remain_len > 0) {
        ssize_t n2 = recv(sock->get_fd(),
                          packet_buffer->str + packet_buffer->length,
                          SW_MIN(buffer_size_ - sizeof(buffer_->info), remain_len),
                          0);
        if (n2 > 0) {
            recv_n += n2;
        }
    }
#else
    recv_n = readv(sock->get_fd(), buffers, 2);
#endif
    if (recv_n == 0) {
        swoole_warning("receive pipeline data error, pipe_fd=%d, reactor_id=%d", sock->get_fd(), info->reactor_id);
        return SW_ERR;
    }
    if (recv_n < 0) {
        // A failed read must not be treated as the arrival of the chunk that was peeked.
        return sock->catch_read_error(errno) == SW_WAIT ? SW_OK : SW_ERR;
    }
    if (recv_n > 0) {
        packet_buffer->length += (recv_n - sizeof(buffer_->info));
        swoole_trace("append msgid=%" PRIu64 ", buffer=%p, n=%ld", buffer_->info.msg_id, packet_buffer, recv_n);
    }

    switch (prepare_packet(recv_chunk_count, packet_buffer)) {
    case SW_READY:
        return recv_n;
    case SW_CONTINUE:
        goto _read_from_pipe;
    case SW_WAIT:
        return SW_OK;
    default:
        assert(0);
        return SW_ERR;
    }
}

/**
 * Notice: only supports dgram type socket
 */
ssize_t MessageBus::read_with_buffer(Socket *sock) {
    ssize_t recv_n;
    uint16_t recv_chunk_count = 0;

_read_from_pipe:
    recv_n = sock->read(buffer_, buffer_size_);
    if (recv_n < 0) {
        if (sock->catch_read_error(errno) == SW_WAIT) {
            return SW_OK;
        }
        return SW_ERR;
    } else if (recv_n == 0) {
        swoole_warning("receive data from socket#%d returns 0", sock->get_fd());
        return SW_ERR;
    }

    recv_chunk_count++;

    if (!buffer_->is_chunked()) {
        return recv_n;
    }

    String *packet_buffer = get_packet_buffer();
    if (packet_buffer == nullptr) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_SERVER_WORKER_ABNORMAL_PIPE_DATA,
                         "abnormal pipeline data, msg_id=%" PRIu64 ", pipe_fd=%d, reactor_id=%d",
                         buffer_->info.msg_id,
                         sock->get_fd(),
                         buffer_->info.reactor_id);
        return SW_ERR;
    }
    packet_buffer->append(buffer_->data, recv_n - sizeof(buffer_->info));

    switch (prepare_packet(recv_chunk_count, packet_buffer)) {
    case SW_READY:
        return recv_n;
    case SW_CONTINUE:
        goto _read_from_pipe;
    case SW_WAIT:
        return SW_OK;
    default:
        assert(0);
        return SW_ERR;
    }
}

ssize_t MessageBus::enqueue_write(Socket *sock, const iovec *iov, size_t iovcnt) const {
    size_t length = 0;
    SW_LOOP_N(iovcnt) {
        length += iov[i].iov_len;
    }
    size_t queued_length = sock->out_buffer ? sock->out_buffer->length() : 0;
    if (queued_length + length > sock->buffer_size) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_OUTPUT_BUFFER_OVERFLOW,
                         "pipe#%d output buffer overflow: (%zu/%u)",
                         sock->get_fd(),
                         queued_length + length,
                         sock->buffer_size);
        // This is the local queue limit, not a kernel ENOBUFS/EMSGSIZE that should reduce the IPC chunk size.
        errno = ENOSPC;
        return SW_ERR;
    }
    if (!sock->out_buffer) {
        sock->out_buffer = new Buffer(sock->chunk_size);
    }
    // No reactor is available to register a writable event now. The bus owner must attach the
    // same wrapper to the next reactor; appending here keeps the old and new packets in one FIFO.
    sock->out_buffer->append(iov, iovcnt, 0);
    return length;
}

bool MessageBus::write(Socket *sock, SendData *resp) const {
    const char *payload = resp->data;
    uint32_t l_payload = resp->info.len;
    off_t offset = 0;
    uint32_t copy_n;

    struct iovec iov[2];

    uint64_t msg_id = id_generator_();
    uint32_t max_length = buffer_size_ - sizeof(resp->info);
    resp->info.msg_id = msg_id;

    auto send_fn = [this](Socket *sock, const iovec *iov, size_t iovcnt) {
        if (swoole_event_is_available()) {
            return swoole_event_writev(sock, iov, iovcnt);
        } else if (defer_write_) {
            return enqueue_write(sock, iov, iovcnt);
        } else {
            // Other callers may have no later event loop or persistent owner to consume a queue.
            // Preserve their synchronous contract instead of accepting writes that can never resume.
            return sock->writev_sync(iov, iovcnt);
        }
    };

    if (l_payload == 0 || payload == nullptr) {
        resp->info.flags = 0;
        resp->info.len = 0;
        iov[0].iov_base = &resp->info;
        iov[0].iov_len = sizeof(resp->info);
        return send_fn(sock, iov, 1) == (ssize_t) iov[0].iov_len;
    }

    if (!always_chunked_transfer_ && l_payload <= max_length) {
        resp->info.flags = 0;
        resp->info.len = l_payload;
        iov[0].iov_base = &resp->info;
        iov[0].iov_len = sizeof(resp->info);
        iov[1].iov_base = (void *) payload;
        iov[1].iov_len = l_payload;

        if (send_fn(sock, iov, 2) == (ssize_t) (sizeof(resp->info) + l_payload)) {
            return true;
        }
        if (sock->catch_write_pipe_error(errno) == SW_REDUCE_SIZE && max_length > SW_IPC_MSG_MIN) {
            max_length = SW_IPC_MSG_MIN;
        } else {
            return false;
        }
    }

    resp->info.flags = SW_EVENT_DATA_CHUNK | SW_EVENT_DATA_BEGIN;
    resp->info.len = l_payload;

    while (l_payload > 0) {
        if (l_payload > max_length) {
            copy_n = max_length;
        } else {
            resp->info.flags |= SW_EVENT_DATA_END;
            copy_n = l_payload;
        }

        iov[0].iov_base = &resp->info;
        iov[0].iov_len = sizeof(resp->info);
        iov[1].iov_base = (void *) (payload + offset);
        iov[1].iov_len = copy_n;

        swoole_trace("finish, type=%d|len=%u", resp->info.type, copy_n);

        if (send_fn(sock, iov, 2) < 0) {
            if (sock->catch_write_pipe_error(errno) == SW_REDUCE_SIZE && max_length > SW_IPC_MSG_MIN) {
                max_length = SW_IPC_MSG_MIN;
                if (resp->info.flags & SW_EVENT_DATA_END) {
                    resp->info.flags &= ~SW_EVENT_DATA_END;
                }
                continue;
            }
            return false;
        }

        if (resp->info.flags & SW_EVENT_DATA_BEGIN) {
            resp->info.flags &= ~SW_EVENT_DATA_BEGIN;
        }

        l_payload -= copy_n;
        offset += copy_n;
    }

    return true;
}

size_t MessageBus::get_memory_size() const {
    size_t size = buffer_size_ + single_packet_.size;
    for (auto &p : packet_pool_) {
        size += p.second->size;
    }
    return size;
}

void MessageBus::init_pipe_socket(const Socket *sock) {
    int pipe_fd = sock->get_fd();
    if ((size_t) pipe_fd >= pipe_sockets_.size()) {
        pipe_sockets_.resize(pipe_fd + 1);
    }
    if (pipe_sockets_[pipe_fd]) {
        // Event-worker replacement initializes the same bus again. Reuse the wrapper:
        // its output queue still owns writes accepted by the previous worker generation.
        return;
    }
    auto _socket = make_socket(pipe_fd, SW_FD_PIPE);
    _socket->buffer_size = UINT_MAX;
    if (!_socket->nonblock) {
        _socket->set_nonblock();
    }
    pipe_sockets_[pipe_fd] = _socket;
}

void MessageBus::release_pipe_sockets() {
    for (auto &_socket : pipe_sockets_) {
        if (_socket) {
            _socket->fd = SW_BAD_SOCKET;
            _socket->free();
            _socket = nullptr;
        }
    }
}

MessageBus::~MessageBus() {
    // These allocations belong to the bus, independently of any PHP request or worker generation.
    // Zend-backed payloads must already have been cleared before their request heap is destroyed.
    release_pipe_sockets();
    free_buffer();
}

}  // namespace swoole
