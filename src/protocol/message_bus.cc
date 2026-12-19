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
    packet_pool_.reserve(SW_CORE_MAP_INIT_SIZE);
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

ssize_t MessageBus::read_peeked_chunk(Socket *sock, String *packet_buffer) {
    const size_t remaining = buffer_->info.len - packet_buffer->length;
    const size_t capacity = SW_MIN(buffer_size_ - sizeof(DataHead), remaining);
    char *dest = packet_buffer->str + packet_buffer->length;

#ifdef _WIN32
    ssize_t n = recv(sock->get_fd(), reinterpret_cast<char *>(&buffer_->info), sizeof(DataHead), 0);
    if (n > 0 && remaining > 0) {
        const ssize_t payload = recv(sock->get_fd(), dest, capacity, 0);
        if (payload > 0) {
            n += payload;
        }
    }
#else
    struct iovec buffers[2] = {{&buffer_->info, sizeof(DataHead)}, {dest, capacity}};
    const ssize_t n = readv(sock->get_fd(), buffers, 2);
#endif
    if (n == 0) {
        swoole_warning(
            "receive pipeline data error, pipe_fd=%d, reactor_id=%d", sock->get_fd(), buffer_->info.reactor_id);
        return SW_ERR;
    }
    if (n < 0) {
        // Peeking the header does not commit the chunk if the subsequent read would block.
        return sock->catch_read_error(errno) == SW_WAIT ? SW_OK : SW_ERR;
    }
    packet_buffer->length += n - sizeof(DataHead);
    swoole_trace("append msgid=%" PRIu64 ", buffer=%p, n=%ld", buffer_->info.msg_id, packet_buffer, n);
    return n;
}

template <MessageBus::ReadMode mode>
ssize_t MessageBus::read_packet(Socket *sock) {
    constexpr bool buffered = mode == ReadMode::BUFFERED;
    auto &info = buffer_->info;
    uint16_t recv_chunk_count = 0;
    while (true) {
        // The peek path requires a complete, atomically delivered DataHead.
        ssize_t n = buffered ? sock->read(buffer_, buffer_size_)
                             : recv(sock->get_fd(), reinterpret_cast<char *>(&info), sizeof(info), MSG_PEEK);
        if (n < 0) {
            return sock->catch_read_error(errno) == SW_WAIT ? SW_OK : SW_ERR;
        }
        if (n == 0) {
            swoole_warning("receive data from socket#%d returns 0", sock->get_fd());
            return SW_ERR;
        }
        if (!buffer_->is_chunked()) {
            return buffered ? n : sock->read(buffer_, sizeof(info) + info.len);
        }

        auto *packet_buffer = get_packet_buffer();
        if (!packet_buffer) {
            swoole_error_log(SW_LOG_WARNING,
                             SW_ERROR_SERVER_WORKER_ABNORMAL_PIPE_DATA,
                             "abnormal pipeline data, msg_id=%" PRIu64 ", pipe_fd=%d, reactor_id=%d",
                             info.msg_id,
                             sock->get_fd(),
                             info.reactor_id);
            if (buffered) {
                return SW_ERR;
            }
            // Only the peek path still has the invalid message in the socket.
            recv(sock->get_fd(), reinterpret_cast<char *>(&info), sizeof(info), 0);
            return SW_OK;
        }

        if (buffered) {
            packet_buffer->append(buffer_->data, n - sizeof(info));
        } else {
            n = read_peeked_chunk(sock, packet_buffer);
            if (n <= 0) {
                return n;
            }
        }

        if (buffer_->is_end()) {
            // Pass the assembled packet through EventData without copying the payload.
            info.flags |= SW_EVENT_DATA_OBJ_PTR;
            memcpy(buffer_->data, &packet_buffer, sizeof(packet_buffer));
            swoole_trace("msg_id=%" PRIu64 ", len=%u", info.msg_id, info.len);
            return n;
        }

        // Preserve the per-round budget: buffered reads count both the datagram and the assembled chunk.
        recv_chunk_count += buffered ? 2 : 1;
        if (recv_chunk_count >= SW_WORKER_MAX_RECV_CHUNK_COUNT) {
            swoole_trace_log(SW_TRACE_WORKER,
                             "worker#%d receives the chunk data to the maximum[%d], return to event loop",
                             swoole_get_worker_id(),
                             recv_chunk_count);
            return SW_OK;
        }
    }
}

ssize_t MessageBus::read(Socket *sock) {
    return read_packet<ReadMode::PEEK_HEADER>(sock);
}

ssize_t MessageBus::read_with_buffer(Socket *sock) {
    return read_packet<ReadMode::BUFFERED>(sock);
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
    size_t size = buffer_size_;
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
    // Zend-backed packet_pool_ entries must already have been cleared before their request heap is destroyed.
    release_pipe_sockets();
    free_buffer();
}

}  // namespace swoole
