# Swoole Changelog

## 6.4.0 (unreleased)

### PHP compatibility

- Add support for PHP 8.6 and raise the minimum PHP version to 8.3. Applications on PHP 8.2 can continue to use Swoole 6.3.
- On PHP 8.6, contexts created with `SWOOLE_HOOK_STREAM_FUNCTION` use the Swoole reactor for coroutine waits, including IOCP on Windows (#6619). Swoole throws `Io\Poll\PollException` for explicit backends other than `Backend::Auto` and for `Event::EdgeTriggered`. Omit these options to use Swoole. To use native PHP polling, disable the stream function hook before creating a new context or disable the Swoole extension. Existing contexts retain their original implementation.

### Coroutine context

- `Swoole\Coroutine::getContext()` now creates contexts with `ArrayObject::ARRAY_AS_PROPS` (#6581). Property and array access share keys, so assigning `$ctx->foo` also updates `$ctx['foo']`. These entries now participate in iteration and counting, and stored objects may be destroyed in a different order. Call `$ctx->setFlags(0)` before use to restore the previous flags for that coroutine.

### Coroutine DNS

- Set `Swoole\Coroutine::set(['dns_edns' => false])` to send plain DNS queries to resolvers that mishandle EDNS (#6577). Set it to `true` to request EDNS explicitly. Omitting the option preserves the c-ares default. This setting applies to new c-ares queries from `gethostbyname()` and `dnsLookup()` and leaves the built-in resolver and DNS cache unchanged.

### HTTP compression

- Set `http_compression_preferred` to a built-in method such as `SWOOLE_HTTP_COMPRESS_GZIP` to break ties between equally acceptable encodings. The default `SWOOLE_HTTP_COMPRESS_NONE` keeps the existing order (Brotli, gzip, deflate, Zstandard). Use `http_compression` to disable compression. HTTP/1.1 and HTTP/2 now evaluate all `Accept-Encoding` field lines together (#6461, #6540).
- Preserve the configured `http_compression_level` during encoding negotiation. Levels above the selected codec's maximum now use its default. Gzip and deflate still use level 1 for a configured level of 0 (#6551).

## 6.3.3 (unreleased)

### Bug fixes

- Prevent HTTP compression levels from wrapping to negative values or changing during compression. Levels above each codec's maximum still use its maximum, and gzip and deflate still map level 0 to 1 (#6551).
- Combine repeated HTTP/1.1 and HTTP/2 `Accept-Encoding` fields so later fields preserve earlier quality values and explicit exclusions (#6461).
- Connect to bracketed IPv6 literals in the bundled coroutine HTTP client while preserving the port and any explicit Host header (#6584).

## 6.3.1 (unreleased)

### Bug fixes

- Report invalid process and signal arguments at PHP API entry points as `SW_ERROR_PHP_FATAL_ERROR`.
- Validate signal numbers at PHP registration and wait entry points before integer narrowing, rejecting zero, out-of-range values and uncatchable signals.
- Unregister Timer callbacks when detaching from a Reactor or freeing the Timer, and prevent an old Reactor from freeing a detached or rebound Timer.
- Preserve the parent's signalfd registration when cleaning up a fork child, avoiding lost child-exit notifications and warnings from another thread's reactor.
- Store Reactor end-of-loop callbacks and exit conditions in fixed contiguous arrays, retaining priority order and avoiding per-entry tree allocations.
- Update Server send-queue statistics after short vectored writes, including progress made before backpressure.
- Preserve PHP's controlled worker shutdown through inherited manager frames in PROCESS mode, including delayed memory-limit errors and their exit status.
- Mark epoll and kqueue reactor descriptors close-on-exec so an executed program does not retain them.
- Advance overdue periodic timers in constant time while preserving their original phase and callback count; release timers whose next deadline cannot be represented.
- Avoid temporary callback allocations in Reactor scalar and vectored writes while preserving the existing C++ callback interface and partial-write buffering behavior.
- Store timer priorities and pointers in a vector-backed indexed min-heap inside Timer, removing the standalone Heap abstraction and per-timer heap-node allocation while retaining timer ordering, cancellation and linear teardown.
- Batch consecutive plain-stream output chunks into bounded vectored writes, preserving partial-write offsets, send accounting, datagram boundaries and sendfile/close ordering.
- Allocate queued BufferChunk headers and their data together, reducing per-chunk allocations while retaining standalone chunk ownership and control-chunk cleanup.
- Keep small coroutine I/O vectors in inline storage, avoiding descriptor-array allocations while preserving owned originals and independent partial-I/O cursors.
- Drain queued Windows IOCP completions before timers and deferred callbacks consume readiness results, so hooked `stream_select()` includes every already-ready descriptor. Bound each drain pass to the current submission count to keep timers and deferred tasks progressing.
- Revalidate borrowed sockets' IOCP association when registering reactor events, so native PHP socket closure and descriptor reuse cannot leave a new socket without completion notifications.
- Close asynchronous Clients and report `onError` immediately when the initial SOCKS5 or HTTP proxy handshake send fails, instead of leaving the connection active until timeout or indefinitely.
- Read generic spinlock contention state atomically with relaxed ordering, retaining CAS acquisition and release semantics without adding read-modify-write operations to the spin loop.
- Return to the reactor when io_uring submission reports `EBUSY`, allowing completion queues to drain before retrying instead of blocking the event loop in a sleep/retry loop.
- Make hooked `stream_socket_sendto()` wait cooperatively under backpressure when a destination is supplied, honoring write timeouts and cancellation while keeping nonblocking and zero-timeout sends immediate.
- Make native io_uring `stat()` follow symbolic links and route `lstat()` through a separate no-follow operation, matching operating-system metadata and errors for file, directory and dangling links.
- Release shared coroutine locks with atomic release ordering and read their state atomically, ensuring protected writes are published before another process acquires the lock.
- Preserve every byte received after an HTTP Client WebSocket handshake, including partial frame headers and complete empty frames, so the first frame is not lost when it arrives with the HTTP 101 response.
- Use socket error codes for asynchronous Reactor sends on Windows, preserving buffered writes on backpressure and reporting fatal socket failures independently of stale C runtime errors.
- Keep asynchronous UDP Client reads nonblocking and return transient read failures to the reactor. Use synchronous waiting and timeout handling for synchronous UDP clients, including nonblocking descriptors.
- Remove the redundant Windows Mutex ownership flag, preventing an old owner from overwriting a new owner's state after releasing the lock.
- Isolate PHP serialization locks, options and reference tables when creating or switching coroutines, including empty states, so a suspended serializer cannot corrupt another coroutine's serialized references.
- Initialize HTTP/2 Server peer settings from protocol defaults instead of local receive configuration. Omitted peer settings now retain their initial frame, HPACK, window and concurrency limits while local SETTINGS advertisements remain unchanged.
- Apply the constructor's coroutine/IPC restrictions to Process Pool `set()`. Reject coroutine mode for socket and message-queue IPC before changing pool or global options, preserving synchronous operation after a rejected update.
- Keep Event callbacks unchanged when `Event::set()` fails validation or a reactor update. Release unused callback candidates on errors, and defer replaced callbacks only after successful updates.
- Validate the complete `task_tmpdir` template, directory type and write/search permissions before replacing the global task-file path. Preserve the previous path on failure, and make Server `set()` reject invalid directories before applying other options.
- Ignore empty Server datagrams without reporting stale receive errors or stopping the receive drain loop. Preserve PHP callback behavior; accepting empty packets requires a native-only option that defaults to disabled, and empty DTLS datagrams never create sessions.
- Keep Task Worker management commands out of `tasking_num` and `task_count`, preserving ordinary task accounting and command failure cleanup.
- Release Server command socket pairs through a single RAII owner, including servers discarded before startup, after borrowed MessageBus wrappers are released.
- Compute Unix datagram routing CRC32 from the effective peer path instead of the sockaddr size, excluding terminators, padding and stale receive-buffer bytes.
- Hash complete Unix peer socket paths in IPMOD dispatch instead of treating the address as an IPv6 sockaddr. Ignore pathname padding, preserve abstract-name bytes, and use FDMOD for unnamed peers.
- Hash only the IPv6 address in IPMOD dispatch, keeping TCP and UDP senders with the same address on the same worker regardless of their source port or other sockaddr metadata.
- Compute UDP6 routing CRC32 from the complete 16-byte IPv6 address, avoiding dependence on stale address-formatting buffer contents and source ports.
- Dispatch datagrams without looking up TCP connection slots. Preserve custom dispatch and supported UDP policies, and fall back to FDMOD for unsupported datagram dispatch modes.
- Validate native cURL multi/easy ownership through object handlers instead of the writable marker, and preserve libcurl removal results without detaching an easy handle from another multi.
- Apply custom dispatch discard/close results only to incoming data. Keep lifecycle notifications deliverable and actually close TCP connections when dispatch requests it, including raw TCP input.
- Preserve each `stream_select()` input set's keys, duplicate streams and order, and count descriptors once per ready set.
- Return zero on coroutine `poll()` timeouts, clear stale result flags, and preserve duplicate descriptor entries and their individual event masks.
- Preserve `waitpid()` process-group selection and exit reporting with io_uring, accept a null status pointer, and reject unsupported wait options without consuming a child status.
- Fix recursive IOCP polling caused by the Windows `poll` compatibility macro. Let coroutine cancellation and Socket close interrupt polling, drain its I/O binding before releasing the descriptor, and reject invalid-descriptor readiness.
- Retry backpressured task-result forwards after `ENOBUFS`, preventing coroutine task waits from timing out during worker reload on macOS when writable notifications do not resume forwarding.
- Rearm Server `BufferFull` after output drains even without a `BufferEmpty` callback. Reject unreachable or overlapping output watermarks before worker startup, and publish Full state before native callbacks can reenter sending or close the connection. See [Server buffer notifications](server-events.md#buffer-notifications).
- Make synchronous HTTP/2 `Response::write()` accept the complete DATA chunk or reject it without sending a prefix, preserving flow-control credit for safe retries after backpressure.
- Load each thread's embedded PHP library without replacing process-global Zend compiler or executor hooks, avoiding races with running interpreters and retaining local library execution semantics (#6455).
- Wake concurrent coroutine Socket close callers when the owner's I/O drain fails, preserving the failed attempt's error across retries. Prevent non-coroutine closes from prematurely resuming suspended release callbacks.
- Fix PHP 8.5 builds with MSVC in C++14 mode by avoiding C++20 designated initializers when registering shutdown functions (#6452).
- Keep THREAD reloads sequential across manager timers and unrelated worker exits, and avoid reloading replacements of targets that exited independently during the round.
- Make worker retirement idempotent and prevent draining workers' callbacks from overwriting a replacement's shared status and counters after asynchronous reload.
- Count PHP threads before native creation and roll back failed starts, closing the startup window in Runtime Hook and main-request shutdown guards for ordinary threads and THREAD server workers/managers.
- Align Table `count()`, `incr()` and `decr()` argument metadata with their existing parameter parsing, avoiding DEBUG-build arginfo/zpp failures while retaining value conversion behavior.
- Atomically acquire and recover shared Table row locks using the owner PID, preventing competing recovery winners and retaining ownership when clearing a locked row. Cache the PID privately and refresh it after fork instead of calling `getpid()` for every row lock.
- Make the fallback Barrier reusable across generations on macOS/BSD and other platforms without pthread barriers, preserving thread and process-shared synchronization.
- Apply the HTTP/2 client's advertised HPACK receive capacity, delaying reductions until SETTINGS acknowledgement and resetting peer defaults on reconnect.
- Replenish HTTP/2 client connection receive credit for discarded DATA, including padding, without updating closed-stream windows.
- Preserve HTTP/2 client HPACK and CONTINUATION state when discarding closed-stream headers and declining server push.
- Reject recursive arrays in thread containers and arguments with `ValueError`, releasing partial conversions and preserving existing container values.
- Keep close-barrier state alive when a Client release hook deletes its Socket, avoiding accesses to freed memory and allocator corruption.
- Retire pending server commands on explicit coroutine cancellation and normal owner shutdown, and ignore late replies safely.
- Settle coroutine task waits with `false` and release independent task callbacks when a received result cannot be unpacked.
- Deliver BASE shutdown close callbacks before destroying the worker reactor; graceful callbacks share the original `max_wait_time` budget.

- Keep hooked PHP streams alive until canceled I/O has returned before completing `fclose()`, including Windows IOCP operations.
- Route coroutine Socket cancellation during name resolution through the resolver's active wait, suppressing late DNS callbacks and rejecting addresses returned after cancellation.
- Stop EOF/length packet delivery when receiving is paused, even with pending WRITE events. Retain undelivered frames and process buffered asynchronous Client data after `wakeup()` without requiring further peer traffic.
- Detach pending DNS requests when a native asynchronous C++ Client closes, preventing late resolver callbacks from accessing a destroyed Client or reconnecting a closed one.
- Release each native cURL easy handle's Swoole state and private multi handle when that easy handle is destroyed, while retaining shared option allocations until the last copy is released.
- Reject `Swoole\Server\Port::set()` after server startup before changing native configuration or the settings array. THREAD workers can still register their local `package_length_func` callback.

## 6.3.0 (2026-11-25)

### Breaking changes

- C++ coroutine `Socket::close()` now waits for pending I/O and descriptor release. Only the first concurrent close succeeds; other close callers wait for completion and return `false` with `EBADF`.
- The coroutine runtime disables the following PCNTL functions while active.
  - `pcntl_signal()` can replace Swoole's signal handlers. Use `Swoole\Process::signal()` to register signal callbacks.
  - `pcntl_sigprocmask()` can unblock signals that Swoole relies on keeping blocked for signalfd delivery.
  - `pcntl_alarm()` can replace or cancel Swoole's process-wide `ITIMER_REAL` timer.
  - `pcntl_waitid()` can block the event loop and consume child exit statuses that Swoole expects to collect.
  - `pcntl_forkx()` can fork without Swoole's pre-fork checks and child runtime cleanup.
- `onClose` and `onBufferFull` are always dispatched from the top-level worker event loop. Active close callbacks and all buffer callbacks are deferred; passive close callbacks run directly from their event-loop notification. Code following `Server::close()` runs before its deferred callback until it returns or yields to the event loop. See [Server event dispatch](server-events.md).
- Raise the minimum supported PHP version to 8.2; PHP 8.1 is no longer supported in 6.3.
- `Server::taskCo()` and `Server::taskWaitMulti()` now share the same behavior. Both preserve the original task keys and input iteration order, including associative and sparse arrays. Pass `array_values($tasks)` to retain positional numeric results.
- Both methods use coroutine waiting inside a coroutine and blocking waiting outside one. `taskCo()` is therefore also available in non-coroutine workers.
- After at least one task is dispatched, both methods return every input key, with `false` for failed or unfinished tasks, including when the entire batch times out. Timeouts set `SWOOLE_ERROR_TASK_TIMEOUT`. Empty batches, batches with no successfully dispatched tasks, and batch setup/read failures still return `false`.
- In `SWOOLE_THREAD` mode, `ManagerStop` now runs after all event, task and user workers finish. Publish a shared stop flag and notify user workers from `BeforeShutdown` instead of `ManagerStop`, so replacements created before the manager receives shutdown can also exit.
- A thread-manager callback calling `reload()` now queues the request instead of immediately entering `BeforeReload`; both reload callbacks run from the manager loop, matching process mode.
- C++ `Server::reload()` now follows PHP's `only_reload_taskworker = false` convention: `false` reloads all workers and `true` reloads task workers only. Update explicit Boolean arguments in C++ callers; PHP arguments and defaults are unchanged.
- C++ `Server::gs` is now private. Use the server's typed state, statistics and counter methods instead of accessing its shared-memory layout directly.
- The built-in static handler now handles only GET and HEAD; other methods reach the application's request callback. Static directory URLs without a trailing slash redirect to the canonical URL while preserving the query string.

### Bug fixes

- Reject `sendwait()` in THREAD mode and when asynchronous output is pending, preventing cross-thread Socket access and writes that overtake queued data. Use `send()` for ordered output. See [Server sending](server-sending.md).
- Restrict THREAD server commands to master-thread calls targeting MASTER. Reject unsupported targets and cross-thread PHP command handlers before dispatch, avoiding invalid manager queues and execution in the wrong PHP VM. See [Server commands](server-commands.md).
- In thread builds, synchronous TCP clients using `SWOOLE_KEEP` can reuse idle connections across PHP threads when the socket type, destination and explicit connection ID match. Pooled connections retain their original timeout, socket settings and framing configuration. Supply `package_length_func` again for any connection configured with that callback. Use distinct IDs for different application session states or settings. The shared pool holds at most 1,024 idle connections and uses a lower limit when the process descriptor limit is small.
- Wait for pending Windows IOCP cancellation completions in `Swoole\Coroutine\Socket::close()` before releasing the descriptor, including listening sockets and TLS operations.
- Fix associative task-array crashes and partial task-dispatch cleanup, building on [#6408](https://github.com/swoole/swoole-src/pull/6408) by @NathanFreeman. Swoole 6.1 and 6.2 receive compatible fixes while retaining their existing result conventions.
- Let the thread manager create, restart and reap all workers. As in process mode, the master notifies the manager after its event loop ends; replacements stop when the manager receives that command. Builds on [#6397](https://github.com/swoole/swoole-src/pull/6397) by @binaryfire.
- Carry the thread-server reload kind in its queued command instead of a caller-written flag, preventing the manager from starting a reload with stale options.
- Keep task threads from changing the master's signal backend, so shutdown and signal cleanup remain consistent across server restarts.
- Fix malformed multipart Range requests aborting the server or producing an incorrect response length. Limit static responses to 16 ranges and fall back to a complete response when the aggregate selected bytes exceed the file size.
- Fix static HEAD bodies and lengths, timezone-dependent conditional responses, index-file modification times, URI path decoding and Connection: close completion. Remove premature static-response corking that could delay small responses.

### Improvements

- Add the opt-in `http2_cancel_on_stream_reset` server option. A peer HTTP/2 reset interrupts the active request coroutine with `Swoole\Coroutine\CanceledException`. Its reason is an associative array with `session_id`, `stream_id`, the HTTP/2 error `code`, and a `message` of `HTTP2 Stream Reset`. Catch the exception in the PHP request handler. An uncaught exception is fatal and terminates the worker process. A reset received while the request is queued skips its callback.
- Add static-file ETag validators and conditional request handling, including strong If-Range matching and precondition precedence, consistently across HTTP/1 and HTTP/2.
- Retain an opened static file through response completion and share it across ranges. Find configured index files directly instead of enumerating the directory.

## 2024-12-16 v6.0.0
# ✨ New Feature:
- Added multi-threading support, require the ZTS version of PHP. Add `--enable-swoole-thread` option to the configure command to activate it.
- Added a new thread class `Swoole\Thread`. @matyhtf
- Introduced thread lock `Swoole\Thread\Lock`. @matyhtf
- Added thread atomic counter `Swoole\Thread\Atomic`, `Swoole\Thread\Atomic\Long`. @matyhtf
- Added safe concurrent containers `Swoole\Thread\Map`, `Swoole\Thread\ArrayList`, `Swoole\Thread\Queue`. @matyhtf
- The file asynchronous operation supports using `io_uring` as the underlying engine for file asynchronous operations. When liburing is installed and Swoole is compiled with the --enable-iouring option, the asynchronous operations of functions such as file_get_contents, file_put_contents, fopen, fclose, fread, fwrite, mkdir, unlink, fsync, fdatasync, rename, fstat, lstat, and filesize will be implemented by io_uring. @matyhtf @NathanFreeman
- Upgraded `Boost Context` to version 1.84. Now, Loongson CPUs can also support coroutines. @NathanFreeman
- Added `Swoole\Thread\Map::find()` method. @matyhtf
- Added `Swoole\Thread\ArrayList::find()` method. @matyhtf
- Added `Swoole\Thread\ArrayList::offsetUnset()` method. @matyhtf
- Added `Swoole\Process::getAffinity()` method. @matyhtf
- Added `Swoole\Thread::setName()` method. @matyhtf
- Added `Swoole\Thread::setAffinity()` method. @matyhtf
- Added `Swoole\Thread::getAffinity()` method. @matyhtf
- Added `Swoole\Thread::setPriority()` method. @matyhtf
- Added `Swoole\Thread::getPriority()` method. @matyhtf
- Added `Swoole\Thread::gettid()` method.
- The file asynchronous engine `iouring` supports multi-threaded polling mode `IORING_SETUP_SQPOLL`. @NathanFreeman
- Added `iouring_workers` to modify the number of `iouring` threads. @NathanFreeman
- Added `iouring_flags` to support modifying the `iouring` working mode. @NathanFreeman
- Added `Swoole\Thread\Barrier` for multi-thread synchronization barrier. @matyhtf
- Added new function and class to set cookies. @matyhtf @NathanFreeman
- Added `non-blocking, reentrant coroutine mutex lock`, which can be used between processes/threads without blocking them. @NathanFreeman
- `Swoole\Coroutine\Socket::getOption()` supports the `TCP_INFO` option. @matyhtf
- `Swoole\Client` synchronous blocking client supports `http` proxy. @matyhtf
- Added asynchronous non-blocking `TCP/UDP/Unix socket` client `Swoole\Async\Client`. @matyhtf
- Optimized the `Swoole\Redis\Server::format()` method to support zero-copy memory, support `redis` nested structure. @matyhtf
- Supports the high-performance compression tool `Zstd`. You only need to add `--enable-zstd` when compiling `Swoole`, and then `zstd` can be used to compress or decode responses between the `http` client and server. @NathanFreeman

# 🐛 Bug Fixed：
- Fixed the issue where installation via `pecl` was not possible. @remicollet
- Fixed the bug where setting `keepalive` was not possible for `Swoole\Coroutine\FastCGI\Client`. @NathanFreeman
- Fixed the issue where exceeding the `max_input_vars` would throw an error, causing the process to restart repeatedly. @NathanFreeman
- Fixed unknown issues caused by using `Swoole\Event::wait()` within a coroutine. @matyhtf
- Fixed the problem where `proc_open` does not support pty in coroutine mode. @matyhtf
- Fixed segmentation fault issues with `pdo_sqlite` on PHP 8.3. @NathanFreeman
- Fixed unnecessary warnings during the compilation of `Swoole`. @Appla @NathanFreeward
- Fixed the error thrown by zend_fetch_resource2_ex when `STDOUT/STDERR` are already closed. @Appla @matyhtf
- Fixed ineffective `set_tcp_nodelay` configuration. @matyhtf
- Fixed the occasional unreachable branch issue during file upload. @NathanFreeman
- Fixed the problem where setting `dispatch_func` would cause PHP's internals to throw errors. @NathanFreeman
- Fixed the deprecation of AC_PROG_CC_C99 in autoconf >= 2.70. @petk
- Capture exceptions when thread creation fails. @matyhtf
- Fixed the undefined problem with `_tsrm_ls_cache`. @jingjingxyk
- Fixed the fatal compile error with `GCC 14`. @remicollet
- Fixed the dynamic property issue in `Swoole\Http2\Request`. @guandeng
- Fixed the occasional resource unavailability issue in the `pgsql` coroutine client. @NathanFreeman
- Fixed the issue of 503 errors due to not resetting related parameters during process restart. @matyhtf
- Fixed the inconsistency between `$request->server['request_method']` and `$request->getMethod()` when `HTTP2` is enabled. @matyhtf
- Fixed incorrect `content-type` when uploading files. @matyhtf
- Fixed code errors in the `http2` coroutine client. @matyhtf
- Fixed the missing `worker_id` property in `Swoole\Server`. @cjavad
- Fixed errors related to `brotli` in `config.m4`. @fundawang
- Fixed the invalid `Swoole\Http\Response::create` under multi-threading. @matyhtf
- Fixed compilation errors in the `macos` environment. @matyhtf
- Fixed the issue of threads not being able to exit safely. @matyhtf
- Fixed the issue where the static variable for response time returned by `Swoole\Http\Response` in multi-threaded mode was not generated separately for each thread. @matyhtf @NathanFreeman
- Fixed `Fatal error` issue caused by `PHP-8.4`'s `timeout` feature in ZTS mode. @matyhtf
- Fixed compatibility issue with the `exit()` `hook` function for `PHP-8.4`. @remicollet
- Fixed the issue where `Swoole\Thread::getNativeId()` did not work in `cygwin`. @matyhtf
- Fixed the issue causing `SIGSEGV` in `Swoole\Coroutine::getaddrinfo()` method. @matyhtf
- Fixed the issue where the runtime TCP module did not support dynamically enabling SSL encryption. @matyhtf
- Fixed the issue where the HTTP client had an incorrect timeout after running for a long time. @matyhtf
- Fixed the problem where the mutex lock of `Swoole\Table` could not be used before the process exited. @matyhtf
- Fixed the failure of `Swoole\Server::stop()` when using named parameters. @matyhtf
- Fixed the crash caused by `Swoole\Thread\Map::toArray()` not copying the key. @matyhtf
- Fixed the issue of being unable to delete nested numeric keys in `Swoole\Thread\Map`. @matyhtf

# ⭐️ Kernel optimization：
- Removed unnecessary checks for `socket structs`. @petk
- Upgraded Swoole Library. @deminy
- Added support for status code 451 in `Swoole\Http\Response`. @abnegate
- Synchronized `file` operation code across different PHP versions. @NathanFreeman
- Synchronized `pdo` operation code across different PHP versions. @NathanFreeman
- Optimized the code for `Socket::ssl_recv()`. @matyhtf
- Improved config.m4; some configurations can now set library locations via `pkg-config`. @NathanFreeman
- Optimized the use of dynamic arrays during `request header parsing`. @NathanFreeman
- Optimized file descriptor `fd` lifecycle issues in multi-threading mode. @matyhtf
- Optimized some fundamental coroutine logic. @matyhtf
- Upgraded the Oracle database version for CI testing. @gvenzl
- Optimized the underlying logic of `sendfile`. @matyhtf
- Replaced `PHP_DEF_HAVE` with `AC_DEFINE_UNQUOTED` in `config.m4`. @petk
- Optimized the logic related to `heartbeat`, `shutdown`, and `stop` for the server in multi-threaded mode. @matyhtf
- Optimized to avoid linking `librt` when `glibc` version is greater than 2.17. @matyhtf
- Enhanced the HTTP client to accept duplicate request headers. @matyhtf
- Optimized `Swoole\Http\Response::write()`. @matyhtf
- `Swoole\Http\Response::write()` can now send HTTP/2 protocol. @matyhtf
- Compatible with `PHP 8.4`. @matyhtf @NathanFreeman
- Added the ability for asynchronous writing at the underlying socket level. @matyhtf
- Optimized `Swoole\Http\Response`. @NathanFreeman
- Improved underlying error messages. @matyhtf
- Supported sharing PHP native sockets in multi-threaded mode. @matyhtf
- Optimized static file service and fixed static file path error issues. @matyhtf
- Multi-thread mode `SWOOLE_THREAD` supports restarting worker threads. @matyhtf
- Multi-thread mode `SWOOLE_THREAD` supports starting timers in the `Manager` thread. @matyhtf
- Compatible with the `curl` extension of `PHP-8.4`. @matyhtf @NathanFreeman
- Rewrite the underlying `Swoole` code using `iouring`. @matyhtf @NathanFreeman
- Optimized timers so that synchronous processes do not depend on signals. @matyhtf
- Optimized the `Swoole\Coroutine\System::waitSignal()` method to allow listening to multiple signals simultaneously. @matyhtf

# ❌ Deprecated：
- No longer supports `PHP 8.0`.
- No longer supports `Swoole\Coroutine\MySQL` coroutine client.
- No longer supports `Swoole\Coroutine\Redis` coroutine client.
- No longer supports `Swoole\Coroutine\PostgreSQL` coroutine client.
- Removed `Swoole\Coroutine\System::fread()`, `Swoole\Coroutine\System::fwrite()`, and `Swoole\Coroutine\System::fgets()` methods.
## 2024-01-24 v5.1.2
- Added support for embed sapi @matyhtf
- Fixed compatibility with PHP 8.3 ZEND_CHECK_STACK_LIMIT @Yurunsoft
- Fixed no Content-Range response header when the range request returns all the contents of the file @Yurunsoft
- Optimized HTTP server performance @NathanFreeman
- Fixed truncated cookie @stnguyen90
- Fixed native-curl crash on PHP 8.3 @NathanFreeman
- Added CLOSE_SERVICE_RESTART, CLOSE_TRY_AGAIN_LATER, CLOSE_BAD_GATEWAY as valid close reasons for websocket @cjavad
- Fixed invalid errno after Server::Manager::wait() @JacobBrownAustin
- Fixed HTTP2 Typo @leocavalcante

## 2022-07-22 v5.0.0

### Added
* Added `max_concurrency` option for `Server`
* Added `max_retries` option for `Coroutine\Http\Client`
* Added `name_resolver` global option
* Added `upload_max_filesize` option for `Server`
* Added `Coroutine::getExecuteTime()`
* Added `SWOOLE_DISPATCH_CONCURRENT_LB` dispatch_mode for `Server`

### Changed
* Enhanced type system, added types for parameters and return values of all functions
* Optimized error handling, all constructors will throw exceptions when fail
* Adjusted the default mode of Server, the default is `SWOOLE_BASE` mode

### Removed

- Removed `PSR-0` style class names
- Removed the automatic addition of `Event::wait()` in shutdown function
- Removed `Server::tick/after/clearTimer/defer` aliases
- Removed `--enable-http`/`--enable-swoole-json`, adjusted to be enable by default

### Deprecated
- Deprecated `Coroutine\Redis` and `Coroutine\MySQL`
