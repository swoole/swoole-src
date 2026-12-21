# Server event dispatch

This document describes the behavior on `master`, introduced in
[16d3d15a7](https://github.com/swoole/swoole-src/commit/16d3d15a798f2e2de32584a66632dd9d52d892e3).
It applies to `Swoole\Server` and its HTTP and WebSocket subclasses in BASE,
PROCESS and THREAD modes.

The command API has separate threading restrictions. See
[Server commands](server-commands.md) for the supported THREAD command targets
and the ownership of PHP command callbacks.

See [Server sending](server-sending.md) for `send()` routing and the restrictions
on synchronous `sendwait()` calls.

## Top-level event loop guarantee

**`onClose` and `onBufferFull` are always dispatched from the top level of the
worker's event loop.** They do not run as nested PHP callbacks inside the
`send()`, `close()` or response operation that generated the event.

| Event | Dispatch behavior |
| --- | --- |
| `onClose` for an active close, including `Server::close()` | Queued as an event-loop defer task. |
| `onClose` for a passive close, such as a peer disconnect | Dispatched directly from the event-loop notification. |
| `onBufferFull` | Always queued as an event-loop defer task. |
| User `onBufferEmpty` callback | Also queued as an event-loop defer task to preserve buffer notification order. |

A deferred callback can start once the current PHP execution returns or yields
control to the event loop. An application coroutine can still be suspended when
the event is dispatched; the guarantee does not require every application
coroutine to finish first.

## Closing a connection

`Server::close()` initiates the close immediately. Its `onClose` callback runs
later, from the event loop. Code following `close()` in the current uninterrupted
PHP execution runs before that callback.

For example, with these callbacks:

```php
$server->on('Receive', function (Swoole\Server $server, int $fd) {
    echo "receive:start\n";
    $server->close($fd);
    echo "receive:end\n";
});

$server->on('Close', function () {
    echo "close\n";
});
```

The output is:

```text
receive:start
receive:end
close
```

The same dispatch rule applies when a response operation actively closes its
connection after a send failure. If the operation throws a coroutine
cancellation exception, the current PHP execution can catch it before a deferred
`onClose` callback starts. This preserves the operation's exception delivery.

## Custom dispatch results

In PROCESS mode, `dispatch_func` may select a worker or return
`SWOOLE_DISPATCH_RESULT_USERFUNC_FALLBACK` to use the configured built-in
dispatch mode. `SWOOLE_DISPATCH_RESULT_DISCARD_PACKET` consumes the incoming
packet without delivering it to a worker. `SWOOLE_DISPATCH_RESULT_CLOSE_CONNECTION`
also consumes the packet and starts the normal TCP close handshake: receiving
stops, and the worker is notified to run `onClose` once before transport cleanup.
For a datagram, CLOSE consumes only that datagram because there is no TCP
connection to close.

DISCARD and CLOSE apply to received data. For CONNECT, CLOSE and buffer
notifications, or an internal routing query without a data packet, these two
results fall back to the configured built-in dispatch mode. They cannot suppress
lifecycle notifications. A nonnegative worker ID returned by the callback still
selects that worker; applications with worker-local session state should route
that session's data and lifecycle events to the same worker.

## Datagram dispatch

IPMOD (4) hashes only the sender IP address for both TCP and UDP. For IPv6,
the input is the 16-byte binary address, excluding the source port, flowinfo,
scope ID and sockaddr padding. Different source ports for the same IP therefore
select the same worker. Existing IPv4 IPMOD behavior is unchanged.

For Unix stream and datagram sockets, IPMOD hashes the complete peer socket
path. Pathname terminators and padding are excluded; abstract names include all
bytes within the returned address length, including embedded NUL bytes. An
unnamed peer has no path, so dispatch falls back to FDMOD. In particular, a Unix
stream client does not need to bind a path to use the server.

In PROCESS mode, datagrams support ROUND (1), FDMOD (2), IDLE_WORKER (3) and
IPMOD (4). Other built-in modes automatically use FDMOD for datagrams, without
changing the configured dispatch mode for TCP connections on the same server.
A datagram's routing key is not a TCP file descriptor and never selects a
`Connection` slot. IPMOD reads the sender address from the datagram itself.

For UDP6, FDMOD uses the CRC32 of the 16-byte binary IPv6 sender address as its
routing key. Formatting another address on the reactor thread or using a different
source port does not change that key. IPv4 routing keys retain their existing
representation.

For Unix datagrams, FDMOD uses CRC32 of the effective peer path, using the same
pathname and abstract-name length rules as IPMOD. The sockaddr header, pathname
terminator and unused buffer contents do not contribute to the key. Unnamed
senders use the empty-path CRC32, which is zero.

A custom `dispatch_func` still runs first. Its native `Connection *` argument is
null for datagrams; the PHP callback receives the datagram routing key as its
second argument. Returning `SWOOLE_DISPATCH_RESULT_USERFUNC_FALLBACK` applies
the datagram rules above, while an explicit worker ID, DISCARD or CLOSE retains
its normal meaning.

## Buffer notifications

Crossing the output buffer's high watermark queues `onBufferFull`. It runs from
the event loop after the current PHP execution gives control back to the loop,
including when a `send()` call triggered the notification.

User `onBufferFull` and `onBufferEmpty` callbacks are queued in notification
order, so deferring Full does not allow its corresponding Empty callback to
overtake it. Internal send-yield coroutine wakeups still happen when the buffer
empty notification is processed.

Reaching the low watermark rearms the next Full notification even if no user
`onBufferEmpty` callback is registered. The two callbacks can be registered
independently. Registering `onBufferFull` does not disable the internal Empty
notification used by `send_yield`.

Watermarks are configured per listening port. A zero `buffer_high_watermark`
selects 80% of `socket_buffer_size`, rounded down with a minimum of one byte.
The default `buffer_low_watermark` is zero. The final settings must satisfy:

```text
0 <= buffer_low_watermark < buffer_high_watermark <= socket_buffer_size
```

Invalid settings are rejected at startup before any worker starts, including
settings on additional listening ports.

The watermarks measure queued user-space data buffers. A queued `sendfile()`
request holds a file reference and a range, rather than loading the whole file
into that buffer, so its remaining file bytes do not contribute to the watermarks.
Neither Full nor Empty is a file-transfer completion notification, and Empty does
not confirm that the peer application has received or processed the data.

In PROCESS mode, buffer callbacks are disabled by default for dispatch modes
without stable connection affinity. `send_yield` requires a supported fixed
dispatch mode. Explicitly enabling unsafe events does not make arbitrary worker
selection suitable for connection-local PHP state.

## Coroutine behavior

`onClose` continues to follow `enable_coroutine`. With coroutines enabled, its
callback coroutine is created from the top-level event loop. With coroutines
disabled, the callback runs directly at that dispatch point.

`onBufferFull` and `onBufferEmpty` callbacks run without an automatically created
coroutine. Deferring these events does not change their coroutine behavior.

## BASE shutdown

Before destroying a BASE worker's reactor, the server dispatches the final batch
of deferred close callbacks for its remaining connections. These callbacks still
run outside Receive/Connect callbacks and before WorkerStop.

With `reload_async` enabled, asynchronous work started by those callbacks may
finish within the worker's original `max_wait_time` budget. Immediate shutdown
does not wait for suspended callbacks. An expired deadline or terminal reactor
stop takes precedence over callback delivery; shutdown never grants a fresh
waiting period to close callbacks.
