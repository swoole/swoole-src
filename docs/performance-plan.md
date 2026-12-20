# Performance optimization plan

This document records completed performance work and evaluated future work.
Completed entries explain the implementation, the workloads that benefit, and
whether the benefit is measured or established only from the code. Deferred
entries require a separate implementation review, regression tests and measurements.

See the [HTTP/1 server work queue](#http1-server-work-queue) for the next experiments in priority order.

## Audit scope

**Updated:** 2026-12-04. **Completed-work snapshot:**
[`be0646032`](https://github.com/swoole/swoole-src/commit/be0646032).

| Version | Commit-log range | Commits examined | Status |
| --- | --- | ---: | --- |
| 6.3.0 | `v6.2.0..v6.3.0` | 569 | Released; completed work below is included in this tag |
| 6.3.1-dev | `v6.3.0..be0646032` | 171 | Merged at this snapshot; not a released-version performance guarantee |

The release tag, rather than the later version-number bump, separates the two
ranges. Merge history includes shared and backported changes; inclusion here does
not imply that a change is exclusive to 6.3. These are commit counts, not counts
of independent optimizations. Related commits are grouped below.

The audit includes performance-bearing changes titled `refactor`, `fix` or
`feat`, including the relevant parts of the broad #6086 and #6093 patches.
Correctness fixes, platform enablement, leak repairs and test-duration reductions
are not automatically counted as throughput optimizations. Reverted candidates
and changes that merely replace raw ownership with RAII receive no invented
speedup. Links identify the implementation commits, not an unreviewed proposal.

## Overall approach

The work reduces repeated costs where they occur:

1. Avoid allocations for small, frequent objects; coallocate data that has one
   lifetime; retain PHP string ownership instead of copying complete bodies.
2. Store frequently traversed state contiguously, reduce alignment padding and
   remove per-node indirection while preserving timer and callback ordering.
3. Amortize transport costs across queued data. Plain streams use bounded
   vectored writes; TLS gathers small plaintext spans before encryption.
4. Move stable work to registration or startup: compile rewrite rules once,
   share cleanup functions, cache safe lookups and initialize immutable BIO tables.
5. Bound backlog processing and file buffering; reuse clean connections and keep
   unrelated work outside critical sections.

The largest measured gains are in allocation-heavy component operations and
already-queued small TCP writes. There is **no measured combined HTTP/RPC QPS
figure for either release**. Independent improvements must not be added or
multiplied: they overlap, and many applications spend most of their time in PHP,
TLS, databases or other work.

### Measured highlights

| Scope | Retained result | Interpretation |
| --- | --- | --- |
| 6.3.0 Timer storage | 8,064 fewer initial pointer-storage bytes per Timer; 40 fewer bytes per TimerNode on the reported 64-bit layout | Storage, not timing or RSS |
| 6.3.1-dev small IOVector | 48.1%–54.9% less descriptor-management time | 1–4 descriptors; no network I/O |
| 6.3.1-dev Buffer | 12.7%–30.6% less append/pop time | Tested 32–4,096-byte payloads |
| 6.3.1-dev queued TCP output | 11.13×–12.51× loopback throughput; 16× fewer send syscalls | Tested multi-chunk queues only |
| 6.3.1-dev Timer heap | 11.9%–22.3% less add/cancel time | Tested 1–32,768 live timers |
| 6.3.1-dev Reactor write dispatch | 2.47%/3.46% less time in the real scalar/vector socket-pair control | Two temporary callback allocations avoided |
| 6.3.1-dev Timer backlog | About 9.8×/450× faster catch-up | 1,000/60,000 missed 1 ms periods; arithmetic benchmark |
| 6.3.1-dev Reactor fixed callbacks | 15.7%–31.2% less default dispatch time | Excludes polling/network I/O; sparse controls can regress |

Full methodology, absolute timings, memory costs and regressions appear under
[Retained measurements](#retained-measurements).

## Completed in 6.3.0

Unless an explicit measurement is given, the benefit below describes avoided
work or storage, not a measured latency or throughput improvement. Historical
layout sizes are specific to the named change and ABI; later changes can alter
those structures again.

### Allocation, copying and compact state

| Work and implementation | Overall design | Completed benefit and limits |
| --- | --- | --- |
| Typed coroutine Channel storage — [6386887b6](https://github.com/swoole/swoole-src/commit/6386887b6), #6093 | Replace the pointer queue with a fixed-capacity typed ring; store PHP zvals directly; use deque storage for waiters. | Removes the separate zval-wrapper allocation/free for each successful PHP push/pop transfer and avoids one list-node allocation per queued waiter. Ring indexing uses a mask for power-of-two capacities. Trades this for capacity-sized upfront storage; cancellation/removal still scans waiters. No retained timing measurement. |
| HTTP Context layout and lazy parsing state — [00d710af2](https://github.com/swoole/swoole-src/commit/00d710af2) | Store request zvals inline, remove redundant response state, retain strings by ownership, use unique ownership for continuation buffers, and separate multipart/fragmented-parser state from ordinary requests. | Fewer auxiliary objects and pointer fields; ordinary requests do not allocate multipart state. Smaller WebSocket settings snapshots avoid carrying unrelated server settings. No retained before/after Context size or throughput measurement. |
| Timer initial storage and shared destruction — [4c79044e6](https://github.com/swoole/swoole-src/commit/4c79044e6), #6363 | Reduce initial heap reserve from 1,024 to 16 slots; register one plain function pointer for user-timer cleanup instead of storing a destructor function object in every node; reorder fields. | With 8-byte pointers, initial pointer storage falls by **8,064 bytes per initialized Timer**. The reported 64-bit layout saves **40 bytes per TimerNode**. These are storage reductions, not measured RSS or a timer throughput claim. Large heaps still grow on demand. |
| String capacity reuse and repeat — [30d775513](https://github.com/swoole/swoole-src/commit/30d775513) | Copy assignment reuses compatible existing storage when it fits. Multi-byte repeat reserves the final capacity and fills it by doubling the copied prefix. | Eligible assignments avoid free/allocation; repeat uses logarithmically many bulk copy calls instead of one append per repetition. Total output bytes remain linear, and the one-byte fill path remains. No retained timing measurement. |
| Buffer layout and vectored-append cursors — [b1fe287c3](https://github.com/swoole/swoole-src/commit/b1fe287c3) | Place the chunk size beside other 32-bit fields; express input/output progress with explicit spans and remaining lengths. | On the conventional LP64 layout, BufferChunk shrinks **40 → 32 bytes**. Cursor refactoring simplifies progress and avoids redundant control flow; it does not establish a new asymptotic complexity or a measured speedup. |
| Channel timeout and worker-state padding — [6f89ddb7e](https://github.com/swoole/swoole-src/commit/6f89ddb7e) | Group pointers, integers and flags by alignment without changing their meaning. | On the conventional 64-bit layout, Channel TimeoutMessage shrinks **40 → 32 bytes**; WorkerGlobal also loses alignment gaps. Savings are per live object, not a measured process-wide memory figure. |
| One-allocation URL encoding — [0b1c788fc](https://github.com/swoole/swoole-src/commit/0b1c788fc) | Count escaped bytes before allocating the exact output size; use ASCII hex helpers for decoding. | Replaces the oversized temporary plus final allocation/copy with **one output allocation**. Counting adds an input pass, so elapsed-time improvement is workload-dependent and unmeasured. |
| Coallocated shared ownership — [77c225e0a](https://github.com/swoole/swoole-src/commit/77c225e0a) | Use `make_shared` for native Client DNS requests and ProcessPool UnixSocket objects; avoid individually erasing Table map entries before destroying the map. | Standard-library implementations can allocate the object and ownership control block together; Table teardown avoids redundant erasure work. Scoped-lock simplification in the same commit has no separately measured benefit. |
| Merged session address caches — [df58ce7b0](https://github.com/swoole/swoole-src/commit/df58ce7b0), #6387 | Store server and client addresses in one session-keyed entry instead of two maps. | Populating both cached addresses needs **one lookup instead of two**, and one map node/erase replaces two. Both address values still exist; total session memory is not halved. This commit merges the caches; the earlier Context packing is counted separately above. |

### HTTP bodies, files and initialization

| Work and implementation | Overall design | Completed benefit and limits |
| --- | --- | --- |
| Bounded HTTP/2 sendfile — [280880cfa](https://github.com/swoole/swoole-src/commit/280880cfa), #6119 | Read only the selected file range through a reusable 64 KiB buffer and send it in chunks. | Replaces whole-source-file buffering with bounded source staging, including when serving a small range of a large file. This does not bound every downstream send queue or make HTTP/2 file transmission kernel zero-copy. Memory-behavior regression tests are included; no throughput figure is retained. |
| Retained static-file handles and direct index lookup — [4445112db](https://github.com/swoole/swoole-src/commit/4445112db), #6327; [b221dfd0b](https://github.com/swoole/swoole-src/commit/b221dfd0b), #6427 | Pass an opened File through response/range handling; look for configured index names directly instead of enumerating directory entries. | Avoids repeated opens for ranges and directory-size-dependent index enumeration. The static-handler work also removes premature corking that could delay small responses. Benefits depend on ranges, directory size and the platform; no retained latency measurement. |
| Raw HTTP Client body sharing — [9dc192bea](https://github.com/swoole/swoole-src/commit/9dc192bea) | Retain the original PHP string across waits and send header/body as separate vectors. | Avoids a full-body copy into the header buffer and its corresponding buffer growth. For a B-byte body, the eliminated duplicate is approximately B bytes of body storage. This is application-buffer copy avoidance, not a claim of zero-copy TLS or kernel transmission. |
| Multipart `addData()` sharing — [56eb01dae](https://github.com/swoole/swoole-src/commit/56eb01dae) | Retain the supplied zend_string; send the part header, content and trailing CRLF as separate spans. | Avoids copying content both when registering it and when assembling a full-size part buffer. Headers and descriptors still require storage; lifetime snapshots and partial writes remain necessary. Memory regression tests cover the avoided large copies; no throughput figure is retained. |
| Resource-backed HTTP uploads — [31f9957f3](https://github.com/swoole/swoole-src/commit/31f9957f3); [2d05b0009](https://github.com/swoole/swoole-src/commit/2d05b0009) | Stream request bodies from PHP resources; use that path for eligible known-length, seekable cURL file uploads, retaining rewind/retry checks. | Eliminates whole-file string materialization for eligible uploads. Staging is bounded rather than proportional to the complete file; unsupported stream cases keep their fallback. This is an added efficient path, not an automatic improvement for every upload. See [request-body behavior](http-client-request-body.md). |
| Rewrite rule registration and manager locking — [e39b2ddb1](https://github.com/swoole/swoole-src/commit/e39b2ddb1) | Compile regex rules when registered and reuse them; bind the current URL by reference. Hold the manager queue lock only around waiting/popping, then perform timer/reload/worker work outside it. | Eliminates per-request regex compilation and an unnecessary URL copy; reduces time blocking queue producers. Compilation failure is handled once at registration. Regex matching/replacement costs remain; no retained throughput or lock-contention measurement. |
| Immediate coroutine cURL start — [fb16a1cf0](https://github.com/swoole/swoole-src/commit/fb16a1cf0), #6299 | Drive the pending libcurl timer action immediately when starting execution. | Avoids an unnecessary initial timer wait before network progress. Actual time saved depends on event-loop scheduling; no fixed millisecond or percentage claim. |
| DNS transaction IDs — [7c8ba1d7a](https://github.com/swoole/swoole-src/commit/7c8ba1d7a) | Seed a thread-local nonzero sequence once, then advance it for queries in the native socket resolver. | Avoids requesting system randomness for every query; the DNS socket remains connected to the configured peer. This affects the native resolver path, not every c-ares/libc lookup. No retained timing measurement. |
| DTLS BIO startup — [2225ad83a](https://github.com/swoole/swoole-src/commit/2225ad83a) | Build the immutable method table during one-time SSL initialization; session creation reads the published pointer. | Removes lazy table construction/checking from session setup and avoids adding a per-session initialization mutex. No DTLS handshake-throughput claim. |
| Timer scheduling rounds — [11e058b29](https://github.com/swoole/swoole-src/commit/11e058b29), #6349 | Use reactor scheduling rounds instead of independently advancing the Timer round. | Centralizes scheduling bookkeeping while retaining next-round behavior. No retained timing measurement; this is not the later heap optimization. |

### Earlier history and small hot-path changes

These changes are included so that the inventory is not limited to commits whose
subjects start with `perf`:

- [dc477f384](https://github.com/swoole/swoole-src/commit/dc477f384), #6086:
  batch kqueue read/write changes into one `kevent()` call where both filters
  are updated, instead of separate calls; use remainder-based Euclid GCD rather
  than repeated subtraction; remove the extra outer doubling/page alignment in
  `String::write()` before calling its capacity-management path. Benefits are
  fewer filter-update syscalls, input-size-bounded arithmetic, and less redundant
  capacity inflation. No timing or RSS measurement is retained. Most other
  changes in this broad commit are correctness checks, not performance gains.
- [6386887b6](https://github.com/swoole/swoole-src/commit/6386887b6), #6093:
  besides the Channel work above, remove Swoole's BEGIN/END_SILENCE opcode hooks
  and save/restore the coroutine error-reporting state directly. This eliminates
  those user-opcode hook calls; context switching still has state-copy costs.
  Its WebSocket unaligned-access fixes preserve the existing word-at-a-time
  masking approach and are not a new vectorization speedup.
- [2b0e44dbd](https://github.com/swoole/swoole-src/commit/2b0e44dbd), #6076:
  remove coroutine HTTP server assignments for request-time fields and a repeated
  protocol entry at this call site, avoiding the associated timestamp calls and
  hash updates. This records a historical behavior change, not a recommendation
  to remove application-visible fields in a patch release.
- [b7e3327d5](https://github.com/swoole/swoole-src/commit/b7e3327d5), #6134:
  remove unused HTTP/2 address maps and their close-time erase calls. The maps
  were unused, so this saves dead bookkeeping, not two populated entries per
  live HTTP/2 session.
- [8a28414a9](https://github.com/swoole/swoole-src/commit/8a28414a9): mark native
  Client buffer extension as unlikely. This supplies a compiler branch-layout
  hint only; no measured speedup or universal branch-prediction benefit is claimed.
- [a9cc4629f](https://github.com/swoole/swoole-src/commit/a9cc4629f) and
  [055e35d4a](https://github.com/swoole/swoole-src/commit/055e35d4a): simplify HTTP
  Client header handling and represent enabled Accept-Encoding values as one
  compile-time string. These simplify code and option handling; the preceding
  encoding literals were already compile-time data, so there is no claimed
  eliminated per-request string join or measured performance gain.

### Performance-conscious refactoring without a benchmark claim

The C++14 ownership series
([b385b0213](https://github.com/swoole/swoole-src/commit/b385b0213),
[56c21878d](https://github.com/swoole/swoole-src/commit/56c21878d),
[619a4c954](https://github.com/swoole/swoole-src/commit/619a4c954),
[a40dc8ee0](https://github.com/swoole/swoole-src/commit/a40dc8ee0),
[0def4d09e](https://github.com/swoole/swoole-src/commit/0def4d09e),
[07d0beebc](https://github.com/swoole/swoole-src/commit/07d0beebc),
[a3fa41d56](https://github.com/swoole/swoole-src/commit/a3fa41d56),
[2da10852e](https://github.com/swoole/swoole-src/commit/2da10852e)) primarily
improves ownership and failure cleanup. Default-deleter `unique_ptr`, scoped locks
and scope-exit guards do not inherently imply a new allocation or a reference
count; equally, replacing a raw pointer alone is not evidence of faster execution.
Only the concrete avoided allocations/copies listed above are credited as gains.

The connection-state refactoring
([92fdc59df](https://github.com/swoole/swoole-src/commit/92fdc59df), #6384)
moves connection initialization to the owner reactor and limits synchronization
to state actually shared with workers or heartbeat processing. It also adds
lifecycle coordination and locking. This is concurrency-correctness work with
attention to hot-path costs, not a measured net Server throughput improvement.
Moving port-protocol initialization before worker threads
([b73a7a1ac](https://github.com/swoole/swoole-src/commit/b73a7a1ac)) similarly
avoids repeated initialization without establishing a steady-state speedup.
The configured error-reporting cache in
[5739c2684](https://github.com/swoole/swoole-src/commit/5739c2684), #6353,
initializes the default once for correct coroutine state setup. It adds the
required state assignment; its title alone does not establish a reduction in
pre-existing per-coroutine work.

## Completed in 6.3.1-dev

| Work and implementation | Overall design | Completed benefit and limits |
| --- | --- | --- |
| Inline small I/O vectors — [284194473](https://github.com/swoole/swoole-src/commit/284194473) | Store up to four original and mutable cursor descriptors inside IOVector; keep heap fallback for larger vectors. | **One descriptor allocation eliminated** for 1–4 vectors; measured descriptor-management time falls 48.1%–54.9%. Larger object and fallback regression are reported below. |
| BufferChunk/payload coallocation — [a80f5c855](https://github.com/swoole/swoole-src/commit/a80f5c855) | Allocate queued data-chunk header and payload in one block; preserve separate control-chunk cleanup. | **One allocation eliminated per data chunk**; measured append/pop time falls 12.7%–30.6%. Does not remove the payload copy. |
| Bounded queued TCP writes — [a7aeedc1c](https://github.com/swoole/swoole-src/commit/a7aeedc1c) | Drain up to 16 spans/64 KiB using writev, consuming a successful prefix once and stopping at control chunks. | **16× fewer send syscalls** in the tested multi-chunk batches; 11.13×–12.51× loopback throughput in those cases. Applies to already-queued ordinary plain streams; datagrams preserve message boundaries. |
| Timer indexed min-heap — [c90f40716](https://github.com/swoole/swoole-src/commit/c90f40716) | Store priority snapshots and TimerNode pointers in one vector; keep the node's index for arbitrary cancellation/update. Remove the standalone Heap and separately allocated HeapNode. | **One allocation eliminated per timer**; add/cancel time falls 11.9%–22.3% in tested sizes. Equal-deadline ordering and logarithmic update/removal remain. The earlier 6.3.0 node-size saving is not counted again. |
| Concrete Reactor write callbacks — [82d80667e](https://github.com/swoole/swoole-src/commit/82d80667e) | Use a local template for concrete scalar/vector write lambdas while retaining the existing public type-erased callback interface. | **Two temporary callback allocations eliminated per tested write**. Real same-process datagram send/receive improves 2.47%/3.46%; isolated dispatch gains are larger. No Socket/Connection fields added. |
| Small TLS write coalescing — [dccb26397](https://github.com/swoole/swoole-src/commit/dccb26397) | Gather small plaintext vectors or queued chunks into a bounded 16 KiB staging buffer, then submit them together; retain the exact attempted span across WANT_READ/WANT_WRITE retries. | Several small writes can share an SSL_write/record instead of producing one per span. Queue gathering is also capped at 16 spans. Adds a bounded plaintext copy and stack storage; no new TLS timing measurement is retained, and plain-TCP results cannot be reused as TLS results. |
| Constant-time periodic catch-up — [7f7b1d0d3](https://github.com/swoole/swoole-src/commit/7f7b1d0d3) | Try ordinary deadline advances, then calculate the next phase arithmetically instead of repeatedly adding missed intervals. | Catch-up is **O(1) rather than O(missed periods)**, while invoking the callback once per selection. Measured speedup is about 9.8× for 1,000 missed periods and 450× for 60,000. Ordinary-path regressions are retained below. |
| Compact fixed Reactor callbacks — [b2b35237e](https://github.com/swoole/swoole-src/commit/b2b35237e) | Replace ordered maps with arrays of 10 end callbacks and 14 exit conditions. Iterate in priority order and skip empty functions; no bitmap or extra sentinel slot. | No per-registration tree node; default dispatch is 15.7%–31.2% faster in the benchmark. Inline storage adds 672 bytes per Reactor on the measured ABI, and sparse/empty controls can be slower. |
| Clean persistent Client reuse across threads — [ec865ab79](https://github.com/swoole/swoole-src/commit/ec865ab79) | Share eligible native synchronous RPC connections with exclusive checkout; retain thread-affine buckets where needed. Release PHP callbacks and reject dirty/buffered connections before pooling. | Eligible cross-thread hits avoid a new connection and, where applicable, TLS handshake. Existing transport/protocol configuration is reused; timeout and PHP callback context are handled separately. Pool locking and liveness checks remain; no retained QPS or handshake-latency measurement. |
| NameResolver lookup reuse — [1b8b70649](https://github.com/swoole/swoole-src/commit/1b8b70649), #6453 | Resolve and retain the resolver object's lookup method; use a known lowercase class-name string and format the node port without a temporary std::string. | Avoids repeated method resolution, temporary class-name allocation and temporary port-string construction. The request-owned Cluster class entry is deliberately **not** cached across PHP requests. No retained timing measurement. |
| Shared Table lock fast path — [b69c86d81](https://github.com/swoole/swoole-src/commit/b69c86d81) | Publish owner PID in the acquisition CAS; cache the process PID privately and refresh after fork. Skip process-existence probes/clock work for same-process contention. | Uncontended acquisition uses one CAS and normally avoids a getpid call per lock. The cache safely falls back if fork-hook setup fails. Correctness is the primary change; no timing claim, and getpid is not assumed to have the same syscall cost on every OS. |
| Parsed HTTP request retention — [4f57b0715](https://github.com/swoole/swoole-src/commit/4f57b0715) | Truncate completed Request::parse() storage to bytes consumed by that request; leave pipelined tail ownership with the caller. | Avoids retaining unrelated following requests in a completed request object. This is input-dependent retained-memory improvement and a parsing fix, not removal of every input copy. No retained RSS measurement. |

### Scheduling and resource-sizing improvements

The following fixes prevent wasted work or inappropriate resource use, but have
no retained throughput measurements:

- [a1987ccea](https://github.com/swoole/swoole-src/commit/a1987ccea): let io_uring
  submission return to the reactor on EBUSY instead of synchronously retrying
  indefinitely inside the event loop. This improves progress under submission
  pressure; it is not evidence that ordinary io_uring I/O is faster.
- [b86e70244](https://github.com/swoole/swoole-src/commit/b86e70244) and
  [7f68f4e48](https://github.com/swoole/swoole-src/commit/7f68f4e48): keep AIO
  retirement and completion ownership explicit and isolate notifications by
  submitting thread/reactor. Completions reside in a queue; an empty-to-nonempty
  transition sends a wakeup, and the reactor takes a batch, rather than requiring
  a socket message carrying each completed event pointer. This coalesces wakeups
  when completions accumulate. Retirement joins and callback execution occur
  outside the queue lock; queue synchronization remains. No notification-count
  benchmark or pool-wide speedup is established.
- [a3ea09fca](https://github.com/swoole/swoole-src/commit/a3ea09fca): honor Linux
  startup CPU affinity when determining available CPUs. Together with the
  earlier cross-platform CPU-limit work in
  [49fb32ea7](https://github.com/swoole/swoole-src/commit/49fb32ea7), #6087,
  this sizes defaults against available resources rather than unrestricted host
  CPU count. It does not change the hardware CPU count after every affinity API
  call or prove a throughput improvement.
- [3ba6a190b](https://github.com/swoole/swoole-src/commit/3ba6a190b): obtain system
  randomness through the common random-bytes helper instead of retaining a
  private `/dev/urandom` descriptor. This removes that private descriptor on the
  getrandom path; the preceding implementation already reused its descriptor,
  so there is **no** claimed open/close saving on every random-number request.

## Retained measurements

These tables publish the existing component results collected on 2026-12-03;
preparing this document did not trigger another build or benchmark. There is no
matched release-wide benchmark for 6.3.0. Its quantitative entries above are
storage/allocation observations, not timing estimates.

### Environment and interpretation

- Intel Core i7-8700K, Linux x86-64, GCC **11.4.0**, C++14,
  `-O2 -DNDEBUG`, no LTO. Earlier commit descriptions saying GCC 12 are incorrect;
  the retained compiler metadata identifies GCC 11.4.0.
- IOVector/Buffer/TCP/heap tests use CPU affinity 0, and CPU 1 for the TCP receiver;
  before/after ABBA ordering; seven samples per process, five for TCP. Values are
  medians of process medians. The initial source snapshot is
  [12a30f01e](https://github.com/swoole/swoole-src/commit/12a30f01e), with each
  comparison isolating its target and sharing unchanged support code.
- Write-callback emulated dispatch tests use CPU 0; their real paired socket
  control uses CPU 2. Fixed-callback array tests use CPU 2 and compare matching full Reactor
  translation units/headers in eight ABBA/BAAB processes, nine 300,000-operation
  samples each. It excludes polling and real network I/O.
- Periodic catch-up compares matching Timer translation units against
  [dccb26397](https://github.com/swoole/swoole-src/commit/dccb26397), in both object
  link orders, with three repetitions of 100 paired ABBA/BAAB rounds. Its frozen
  fake clock isolates scheduling arithmetic; production clock-read cost is
  excluded. Historical discarded candidates are not used here.
- Allocation counters count C++ new/new[] requests in the measured thread,
  including occasional deque allocations; they do not measure RSS, all malloc
  traffic, allocator metadata or peak live bytes.
- Time reduction is `(before - after) / before`; throughput multiple is
  `after / before`. Figures are rounded. No confidence intervals, production
  traffic profiles or matched macOS/Windows performance results were collected.

#### IOVector: descriptor setup, progress and destruction

One operation constructs an owned vector, advances its cursor by one byte, reads
remaining length and destroys it. Each sample runs 1,000,000 operations; no socket
I/O is included.

| Descriptors | Before, ns/op | After, ns/op | Time change | Allocations/op |
| ---: | ---: | ---: | --- | --- |
| 1 | 18.855 | 9.795 | 48.1% lower | 1 → 0 |
| 2 | 19.695 | 8.880 | 54.9% lower | 1 → 0 |
| 4 | 18.935 | 9.525 | 49.7% lower | 1 → 0 |
| 8 | 22.725 | 24.155 | **6.3% higher** | 1 → 1 |

`sizeof(IOVector)` grows **40 → 168 bytes** on this ABI. This is 128 extra bytes
in the descriptor object, not in every Socket/Connection. The 8-descriptor
fallback costs an additional 1.43 ns in this test; no universal no-regression
claim is supported.

#### Buffer: allocate, copy and release one queued data chunk

Each sample performs 300,000 append/pop pairs on an already-constructed Buffer.

| Payload | Before, ns/pair | After, ns/pair | Time reduction |
| ---: | ---: | ---: | ---: |
| 32 B | 32.260 | 22.390 | 30.6% |
| 256 B | 33.980 | 24.505 | 27.9% |
| 4,096 B | 78.520 | 68.560 | 12.7% |

Measured allocation requests fall **2.0156 → 1.0156 per pair**, including deque
storage. The copied payload size is unchanged; this is not a measured RSS saving.

#### Already-queued plain TCP chunks: real loopback I/O

The sender is nonblocking with TCP_NODELAY. Each sample sends 300 batches;
throughput timing includes consumption of all sample bytes by the receiver.
Both variants use the same coallocated Buffer and optimized common send path.

| Batch | Before, MiB/s | After, MiB/s | Throughput | Send syscalls per batch |
| --- | ---: | ---: | ---: | --- |
| 1 × 256 B | 45.885 | 47.085 | 1.03× | 1 send → 1 send |
| 16 × 256 B | 47.325 | 526.915 | 11.13× | 16 send → 1 writev |
| 256 × 64 B | 11.965 | 149.645 | 12.51× | 256 send → 16 writev |

Median sender-batch time falls **78.810 → 6.780 µs** for 16 × 256 B and
**1,261.370 → 100.825 µs** for 256 × 64 B. Corresponding P99 summaries fall
129.840 → 14.805 µs and 1,971.840 → 162.035 µs. These measure enqueue/drain,
not application round trips; P99s aggregate per-process summaries, not a pooled
latency distribution. The single-chunk median is essentially unchanged
(4.615 → 4.620 µs); its small throughput/P99 differences are not an established gain.

This is the reactor's writable-event drain of queued stream output, not inbound
packet batching. TLS and datagrams were excluded from this isolated comparison.
Later TLS coalescing is a separate change with no equivalent timing table.

#### Timer: indexed heap

Add/cancel is one insertion plus one cancellation, with timers cancelled in a
fixed random order. Construction is outside timing; rounds use 300,000 pairs
for one live timer and 131,072 pairs for larger sets.

| Live timers | Before, ns/pair | After, ns/pair | Time reduction |
| ---: | ---: | ---: | ---: |
| 1 | 94.105 | 82.950 | 11.9% |
| 1,024 | 157.360 | 133.020 | 15.5% |
| 32,768 | 274.120 | 213.060 | 22.3% |

Normal requests fall **3 → 2 allocations per timer**, excluding vector growth
and map rehashing. TimerNode remains 96 bytes at this change. The removed
HeapNode occupied a separate 24-byte object, but vector entries grow from 8-byte
pointers to 16-byte priority/pointer pairs. Saving one 24-byte allocation does
not establish a 24-byte reduction in resident memory per live timer.

| Operation | Live timers | Before, ns/op | After, ns/op | Time reduction |
| --- | ---: | ---: | ---: | ---: |
| Unchanged deadline | 1,024 | 3.323 | 1.734 | 47.8% |
| Changed deadline | 1,024 | 32.284 | 23.734 | 26.5% |
| Changed deadline | 32,768 | 68.815 | 40.249 | 41.5% |
| Expiry, per node | 1,024 | 51.602 | 37.107 | 28.1% |
| Expiry, per node | 32,768 | 56.529 | 39.835 | 29.5% |

A separate deterministic old/new harness performed 500,000 random
add/update/remove/select steps with identical callback traces, including legacy
ordering for equal deadlines. This is correctness evidence, not timing data.

#### Reactor write callbacks

The emulated 256-byte direct-write case isolates dispatch; it is not network I/O.

| Operation | Before, ns/op | After, ns/op | Allocations/op |
| --- | ---: | ---: | --- |
| Scalar dispatch | 55.582 | 9.647 | 2 → 0 |
| Vector dispatch | 59.870 | 10.972 | 2 → 0 |
| Scalar append/pop on an existing queue | 75.495 | 37.320 | 3.015625 → 1.015625 |
| Vector append/pop on an existing queue | 93.738 | 48.109 | 3.015625 → 1.015625 |

A separate same-process Unix datagram socket pair, sending/receiving 256 bytes,
measures median paired time reductions of **2.47% scalar / 3.46% vector** over
100 alternating paired rounds, with 5,000 operations per phase. The optimized
variant is faster in 71/100 and 83/100 rounds respectively. Cross-process I/O
results were noisy, including regressions. The measured object-file text section
increases by **1,285 bytes**; the isolated 80%+ dispatch reduction must not be
presented as an 80%+ socket or Server throughput gain.

#### Periodic Timer backlog catch-up

The callback still runs once per selection and deadlines remain phase-aligned;
missed periods are skipped rather than replayed.

| Missed 1 ms periods | Link order | Before, ns/op | After, ns/op | Speedup |
| ---: | --- | ---: | ---: | ---: |
| 1,000 | Candidate first | 295.838 | 30.212 | 9.79× |
| 1,000 | Baseline first | 293.035 | 29.645 | 9.88× |
| 60,000 | Candidate first | 14,435.312 | 31.612 | 456.63× |
| 60,000 | Baseline first | 15,977.288 | 35.535 | 449.62× |

Ordinary on-time expiry is **16.048 → 17.509 ns** in one layout and
**18.202 → 18.380 ns** in the other. With 64/1,024 registered timers and one
on-time expiry, extra cost ranges approximately **0.09–1.62 ns** across the
recorded layouts. These small absolute regressions are retained. No Timer
initialized means the lazy wrapper remains unchanged; there is no matched final
measurement for an initialized but empty Timer or a large simultaneously-due
batch. Rare active-postponement behavior is correctness-tested, not a tuning target.

#### Fixed Reactor callback arrays

Small registered functions no longer need map-node allocations. Large
std::function captures may still allocate.

| Dispatch case | Before, ns/op | After, ns/op | Time change |
| --- | ---: | ---: | --- |
| Constructor defaults, exit checks disabled | 25.001 | 17.202 | 31.2% lower |
| Constructor defaults, exit checks enabled | 33.457 | 28.217 | 15.7% lower |
| Five end callbacks | 19.636 | 12.140 | 38.2% lower |
| All ten end callbacks | 34.592 | 15.053 | 56.5% lower |
| Two exit conditions | 9.031 | 11.614 | **28.6% higher; +2.583 ns** |
| Three exit conditions | 12.768 | 12.901 | **1.0% higher; +0.133 ns** |
| All fourteen exit conditions | 54.829 | 25.080 | 54.3% lower |
| First exit condition rejects | 3.369 | 3.629 | **7.7% higher; +0.260 ns** |
| No end callbacks, explicit empty control | 1.952 | 8.578 | **+6.626 ns** |
| No exit conditions, explicit empty control | 2.384 | 9.188 | **+6.804 ns** |

Normal constructors install defaults. Empty/sparse arrays still scan reserved
slots, explaining why some controls get slower. On this ABI `sizeof(Reactor)`
grows **1,192 → 1,864 bytes (+672)** per Reactor, in exchange for eliminating
container-node allocations and pointer chasing. There is no extra trailing
sentinel; the arrays include the last real callback ID.

### Evidence limits and follow-up

The numerical tables above are transcribed from the retained development
measurements, with their compiler correction and final-source caveats. Raw local
harnesses/logs are not part of this public document; the commit links identify
production implementations but do not by themselves reproduce these numbers.
The historical core report, Reactor write/callback reports and final Timer
catch-up report are the underlying records, rather than fresh release benchmarks.

Before advertising an overall release speedup, collect an optimized whole-server
HTTP/RPC benchmark and representative vector-size, TLS and timer distributions
on supported platforms. Keep ordinary large/contiguous sends and empty/sparse
controls. Avoid further code complexity solely to remove sub-nanosecond noise;
readability and behavior preservation remain acceptance criteria.

The rejected `always_chunked_transfer_` change is not implemented and contributes
none of these results. Bounded length-framing prefetch remains deferred below.

## Deferred work

### Bounded prefetch for fixed-length framing

**Status:** deferred; excluded from Swoole 6.3.1. No delivery version is assigned.

**Origin:** the length-framing performance suggestion in
[#6460](https://github.com/swoole/swoole-src/issues/6460).

#### Motivation and scope

`Protocol::recv_with_length_protocol()` can receive a complete plain-stream
packet in two system calls: one for its length field and another for its body.
Bounded prefetch into the existing receive buffer may reduce this overhead for
small fixed-length RPC packets, especially when several packets are queued.

The initial candidate is limited to the built-in fixed-length parser on plain
stream sockets. It targets Reactor Server and native asynchronous Client reads.
Coroutine Socket receive framing is a separate state machine and requires a
separate assessment.

TLS, WebSocket, HTTP/2, MQTT and custom or dynamic length callbacks must retain
their existing read strategies unless independently justified. These consumers
must still be included in regression testing of the shared implementation.
In particular, two TLS framing reads can consume one already-decrypted record;
larger application reads do not necessarily reduce socket I/O.

#### Design constraints

- Reuse existing receive storage and bound prefetch size. Do not read an
  arbitrarily grown buffer merely because it has spare capacity.
- Preserve frame limits, packet contents, custom callback semantics and protocol
  transitions, including buffered bytes after an upgrade.
- Preserve pause/resume and close handling when callbacks interrupt dispatch.
- Evaluate EOF handling, dispatch fairness and callback ordering. A byte limit
  alone does not bound callback execution time.
- Include the cost of `buffer->reduce()` in measurements: repeatedly moving
  remaining bytes can offset syscall savings in a dense batch.
- Prefer a local change without new public settings or per-connection caches.

#### Evidence required before implementation is accepted

Measure single packets, queued batches, fragmented input, header-only packets
and large packets. Include unchanged-path controls for TLS and specialized
length parsers, and report regressions as well as gains. Component results must
not be presented as whole-server throughput improvements.

Regression coverage must include BASE/PROCESS Servers, asynchronous Clients,
TLS 1.2/1.3, WebSocket extended headers and masking, HTTP/2 framing and protocol
upgrades, as well as callback-triggered pause, resume and close. Verify supported
platforms before adoption.

The evaluation prototype is not ready to merge: it changes partial-body EOF
timing and showed a control-path regression in one measurement. Those issues
must be resolved explicitly. This item remains planned independently of the
closure of the original review discussion.

## HTTP request paths and status lines

Ordinary request paths share an owned Zend string reference instead of copying
and decoding the same bytes. Escaped paths allocate once, copy the unchanged
prefix and decode the suffix. PHP's plus, percent, malformed-escape and binary
semantics remain intact for HTTP/1 and HTTP/2. Request header arrays reserve
16 buckets to avoid early growth with browser-sized headers.

Common HTTP/1 status codes append one complete static status line. Default
status and explicit 200 take the shortest path; uncommon codes and custom
reasons retain the general implementation. This reduces the ordinary status
line from three appends to one and removes its status-message lookup and
length scan.

In controlled PHP 8.5 NTS measurements, the path/header changes reduced user
instructions per request by roughly **0.5%**, and the status-line change by
roughly **0.2%** in its separate comparison. These small component results do
not establish a stable application throughput improvement and must not be
added together. Workloads, allocation behavior and surrounding PHP work can
change the benefit.

### Bounded scans and optional vector backends

HTTP header termination uses bounded searches, retaining the final three bytes
across fragmented input. The x86 path skips between newlines with `memchr`;
dense malformed input falls back to vector scanning. AArch64 uses NEON scanning
directly. Response header validation scans full SSE2/NEON blocks, then uses
scalar order to preserve the first CR/LF-versus-NUL warning. Tiny values retain
the scalar path.

WebSocket masking keeps small payloads on the original word-sized loop, uses
SSE2/NEON for larger blocks, and selects AVX2 only when supported at runtime.
llhttp likewise uses runtime-selected SSE4.2 or baseline AArch64 NEON scanners
for sufficiently large input, leaving small fragments in its scalar loop.

Autoconf and CMake test compiler support for individual x86 target functions.
They do not add global SSE4.2/AVX2 flags or raise the extension's ISA baseline;
unsupported compilers and CPUs retain the compatible backends. On one x86-64
host, a roughly 1 KiB browser-shaped header block scanned about six times faster,
and masking hot buffers of 1–64 KiB gained about two to three times. Small frames
and tiny parser fragments regressed. With the constant-step SSE loops described
below, the full-request llhttp comparison retired about one-third fewer
instructions and took roughly 12% less time for the tested browser request.

A matched single-process BASE comparison used PHP 8.5 NTS, disabled coroutines,
128 KeepAlive connections and alternating wrk runs. Server user instructions per
request fell by about 9%, but user cycles were roughly unchanged and throughput
changes crossed zero. These results do not establish a stable aggregate HTTP
throughput improvement.

Swoole runtime implementations, CPU selection policy and ordinary-instruction
fallbacks are kept together under `src/simd/`. Their public entry points use
`swoole::simd::http_*`, `websocket_*`, `hash_*` and `string_*`; protocol and
PHP binding code call byte-range interfaces without instruction-set types or intrinsics.
The llhttp backends remain with the parser under `thirdparty/llhttp/`.
Compiler capability detection only makes an optional backend available;
runtime CPU checks still decide whether it may execute.


### Datagram hashes and bounded delimiter searches

Datagram routing now uses one CRC32C algorithm for IPv6 address keys and Unix
peer-path keys. The numeric routing key can change; equal-input consistency
between hardware and ordinary backends is retained. This internal hash is
separate from PHP's standard IEEE `crc32()` checksum. x86 uses runtime-selected
SSE4.2 CRC instructions; little-endian ARM64 Linux checks HWCAP before using its
CRC32C instructions. A constexpr C++14 lookup table provides the same CRC32C on
unsupported targets. There is no retained IEEE backend or generic CRC framework.
Compiler probes do not raise the extension's ISA baseline.

Short-key component measurements on one x86-64 host improve by roughly five
times for a 16-byte key and twenty times for a 108-byte key compared with the
previous byte-wise CRC32 dispatch hash. This comparison includes the authorized
algorithm change; it is not an IEEE CRC32 compatibility or datagram QPS claim.

EOF framing and HTTP-client delimiter searches use SSE2/NEON to filter candidate
positions by the delimiter's first and last bytes, followed by bounded `memcmp`
for exact binary matching. Short buffers retain an inline path; an immediate
match precedes vector selection. Dense candidate blocks fall back for the whole
remaining input to avoid repeated per-block helper calls. Large-buffer component
cases gain roughly three to four times; short and dense controls remain part of
validation and can have small regressions. These timings are not TCP throughput.

Further candidates need separate profiles and boundary tests:

- `Request::get_protocol()`: find the request-target terminator with a combined
  space/CR/LF scan, retaining fragmented-input state and invalid-line behavior.
- `Request::parse_header_info()`: skip ignored values by line rather than checking
  every byte; preserve Content-Length and Transfer-Encoding validation.
- Chunk extensions and trailers: combine CR/LF searches for long lines while
  preserving the first invalid bare-LF result and the tiny-line path.

Base64 currently serves short handshake/authentication and random-string paths,
so it has lower priority than per-packet framing. Locale-sensitive case conversion
needs a separate semantics audit. Existing libc byte-search and case-comparison
calls should be profiled before replacing their own CPU-dispatched backends.


### Constant full-vector steps in llhttp SSE scanning

The vendored llhttp 9.3.0 already contains the NEON loop from
[llparse #74](https://github.com/nodejs/llparse/pull/74) and the WASM pattern from
[#75](https://github.com/nodejs/llparse/pull/75). The latter explains why a full
vector should advance the input pointer by a constant after branching on the
match result: the next input address should not wait for vector-to-scalar
conversion. This same optimization is now applied to Swoole's SSE value and
field scanners, while preserving partial-range field rescans.

Disassembly confirms immediate 16-byte advances on successful full blocks.
An isolated parser comparison shows roughly 8% less time for a browser-shaped
request and roughly half the time for a request with a 1 KiB header value.
The browser case retires slightly more instructions while using fewer cycles;
instruction counts alone do not capture this dependency-chain improvement.
Short fragments do not enter SIMD and their varying controls are not credited
as gains. A subsequent end-to-end comparison including these loops again found
roughly 9% fewer server user instructions per request, with no stable change in
cycles, CPU time, memory or aggregate HTTP throughput.

### Request framing and small-frame dispatch

HTTP method names carry compile-time lengths. Request-target scanning finds the
first space, CR or LF in bounded SSE2/NEON blocks, with a scalar tail and fallback.
Header pre-parsing skips ignored values with bounded newline searches while
retaining CRLF boundaries and the existing framing rules. In a browser-shaped
component comparison, request-line cycles fell by roughly 80% and header
pre-parsing cycles by roughly 40%; their combined framing cost roughly halved.
Short request lines remained approximately unchanged.

WebSocket masking isolates the small word loop from vector dispatch and its
initialization. The private AVX2 function is aligned to avoid an unfavorable
instruction-fetch boundary observed during testing. Small-frame component costs
fell by roughly 10%–35%, although the 128-byte boundary still regressed. This is
local code layout and does not raise the binary's instruction-set baseline.

An incremental single-process BASE comparison against the first SIMD version
retired roughly 7% fewer server user instructions per request. Cycles, CPU time,
memory and aggregate throughput remained broadly unchanged within the observed
variation. These component improvements do not establish a server QPS gain.

## HTTP/1 server work queue

Planned on 2026-12-14 after [#6555](https://github.com/swoole/swoole-src/pull/6555).
Start with small changes that remove a send or an allocation. Evaluate each
item independently against the last accepted version. Record the result and
commit or the reason for deferral here before moving on.

### P0 — Reduce sends for medium responses

- [x] **1. Raise the HTTP/1 response append threshold to 32 KiB.**
  [686e75e30](https://github.com/swoole/swoole-src/commit/686e75e30)
  changes only `SW_HTTP_MAX_APPEND_DATA` in production code. For bodies over
  16 KiB and up to 32 KiB after optional compression, `end()` now submits the
  headers and body in one server send. This also reduces `response_count` by
  one per affected response. Larger bodies still use two sends.

Six rounds rotated all three thresholds through every execution order on a
shared Linux host. Each run used PHP 8.5.1 NTS, a Release build, one BASE
worker, 64 loopback keep-alive connections, compression off, a one-second
warm-up and four seconds of measurement. The server cycled through bodies
of 2 B, 20 KiB, 1 KiB, 28 KiB, 2 B, 32 KiB, 4 KiB and 64 KiB. Three of every
eight responses thus changed send count. Values are means across runs.

| Threshold | Requests/s | p99 (ms) | CPU µs/request | Peak RSS (KiB) |
| --- | ---: | ---: | ---: | ---: |
| 16 KiB | 58,064 | 2.138 | 17.20 | 34,363 |
| 24 KiB | 59,243 | 2.095 | 16.87 | 34,567 |
| 32 KiB | 63,571 | 1.954 | 15.72 | 34,447 |

The 32 KiB build beat 16 KiB in all six rounds (+9.5% on average). Kernel
cycles per request fell 13.2% while user cycles rose 4.2%. The gain depends
on the response size distribution. Small and 64 KiB controls showed no
consistent change. BASE checks covered plain TCP, TLS, a slow reader and
the send count on both sides of each threshold.

Retaining 256 request objects after returning 32 KiB bodies held an additional
7 MiB of PHP memory (28 KiB per request) because the context keeps its write
buffer. PROCESS still applies `output_buffer_size` per send. Deployments with
a small custom limit should allow room for headers and body together.

### P1 — Keep chunked output changes local

- [x] **2. Send the headers with the first small chunk.** When the first
  `write()` receives 1–32,768 bytes, it submits the header and framed chunk
  in one server send before returning. Empty writes and larger chunks retain
  the previous behavior. Later chunks and the final terminator are unchanged.

With the same BASE setup as item 1, four alternating pairs per workload
used 128-byte chunks, one second of warm-up and three seconds of measurement.
The table reports mean throughput and mean full-response p99 across runs.
Send counts include the terminator from an empty `end()` without trailers.

| Chunks | Server sends | Requests/s before → after | Change | p99 before → after (ms) |
| --- | --- | ---: | ---: | ---: |
| 1 | 3 → 2 | 41,451 → 49,959 | +20.5% | 2.742 → 2.467 |
| 8 | 10 → 9 | 15,167 → 16,450 | +8.5% | 6.534 → 5.824 |
| 64 | 66 → 65 | 2,588 → 2,677 | +3.4% | 30.444 → 28.989 |

Separate single-connection checks measured median time to first byte of
26–28 µs across all six cases. The regression test waits for the client
to read the complete first chunk before the server calls `end()`. Additional
checks covered the 32 KiB boundary, disconnects and retry after a failed
first send. Long streams save only one send per response.

- [x] **3. Format chunk sizes in caller-owned storage.** The inline overload
  of `swoole_dec2hex()` writes digits at the end of the supplied buffer and
  returns their count. HTTP/1 appends the digits and CRLF together. This
  removes one allocation, one free and a `strlen()` per chunk. In a separate
  64-write check, calls to the allocating overload fell from 64 to zero.
  Tests cover binary content and hexadecimal boundaries through 65,536 bytes.

The two-argument C++ overload now returns a null-terminated string owned by
`std::unique_ptr<char[]>`. Native callers must rebuild and use `.get()` for
borrowed access instead of freeing the result manually. The PHP API is unchanged.

Repeating the item 2 benchmark against `84fe52f65` gave the following means
across four pairs. Throughput varied in both directions. At 64 chunks, kernel
work accounted for about 93% of server cycles, so the reduction in user
instructions did not translate into a consistent throughput gain.

| Chunks | User instructions/request before → after | User cycles/request | Requests/s before → after |
| --- | ---: | ---: | ---: |
| 1 | 12,840 → 12,640 | −1.7% | 50,881 → 50,367 |
| 8 | 21,774 → 19,451 | −11.3% | 16,389 → 16,945 |
| 64 | 93,486 → 74,479 | −15.1% | 2,666 → 2,616 |

### P2 — Investigate only where the workload benefits

- [x] **4. Preserve receive-buffer ownership flags during local dispatch.**
  `MessageBus::pass()` now adds `SW_EVENT_DATA_PTR` without clearing
  `SW_EVENT_DATA_POP_PTR`. In BASE and THREAD, `BaseFactory::dispatch()`
  sets that flag when a single stream packet covers all buffered bytes,
  the parser has consumed them all and the packet length reaches
  `SW_RECV_BUFFER_POP_MIN_SIZE` (32 KiB by default). The PHP receive
  handler adopts the buffer's Zend string. This rule excludes pipelined
  tails, payload slices and separate reassembly buffers.

In two preliminary pairs, transferring 4 KiB and 16 KiB POSTs changed
throughput by −5.2% and +0.4%. Both 32 KiB pairs improved. Replacing every
buffer with 64 KiB also reduced 128 KiB throughput by 14.8%. Keeping the
original capacity lets the reactor discard oversized buffers as usual.

The current PHP handler uses `assign_zend_string_by_val()` to set the length
and terminator directly. It keeps the original allocation until the last
reference is released. Both variants allocate a replacement socket buffer
of the same capacity during `pop()`. Shrinking the old string afterwards
cannot avoid that allocation.

On PHP 8.5.1 NTS, a BASE worker retained 128 requests per case. Compared
with shrinking the string, direct adoption used the same PHP heap space
for repeated fixed-length bodies of 64, 96, 128 and 256 KiB. It used
32 KiB more per 32 KiB body, or 88 KiB more after a 120 KiB body on the
same connection. A 193 KiB chunked body grew the buffer to 256 KiB and
retained 64 KiB more per request. With no retained requests, the next
idle measurement of `memory_get_usage()` matched the starting value in
each case. This measures live allocations, not process RSS.

The throughput table and boundary check below measured the earlier
`zend_string_truncate()` variant against `5442a99f2`. Four alternating
pairs used the same BASE setup as item 1. Each run warmed up for one second and measured
for two seconds. The handler checked Content-Length and returned `OK`.
POST sizes below refer to the binary body. The measurements include buffer
replacement and exclude any extra copy a PHP call to `getContent()` makes.

Values are means before and after the change. The median of the four paired
throughput changes helps interpret the variation on this shared machine.

| Request | Requests/s | Mean change | Median paired change | p99 (ms) | CPU µs/request | Peak RSS (KiB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| GET | 78,156 → 77,873 | −0.4% | −1.8% | 1.450 → 1.514 | 12.73 → 12.77 | 33,760 → 33,792 |
| POST 32 KiB | 49,758 → 56,276 | +13.1% | +7.7% | 2.709 → 2.106 | 20.41 → 17.77 | 35,839 → 35,941 |
| POST 48 KiB | 39,680 → 42,271 | +6.5% | +6.2% | 2.673 → 2.602 | 25.26 → 23.85 | 36,832 → 37,038 |
| POST 64 KiB | 27,028 → 28,458 | +5.3% | +2.7% | 3.506 → 3.415 | 37.13 → 35.27 | 37,963 → 37,924 |
| POST 128 KiB | 21,909 → 24,636 | +12.4% | +12.7% | 4.375 → 3.942 | 45.72 → 40.56 | 33,913 → 33,799 |
| POST 256 KiB | 13,410 → 14,634 | +9.1% | +8.2% | 7.101 → 7.044 | 74.56 → 68.08 | 34,224 → 34,153 |

For a separate boundary check, the request line and headers took 99 bytes
and the body took 32,669 bytes. At exactly 32,768 bytes the packet qualified
for transfer. Across four pairs, throughput rose from 44,246 to 49,319
requests/s (+11.5%, median paired change +9.9%). CPU time fell from 22.66
to 20.31 µs/request. One pair was 0.7% slower. The threshold is a tuning
choice for this workload and allocator.

- [ ] **5. Reuse unformatted response header keys.** Compare the existing
  `zend_string` overload with the current path for `header(..., false)`.
  Preserve numeric keys, direct property writes and final output validation.
  Measure identical API calls and wire bytes with 0, 3 and 12 custom headers.
- [ ] **6. Profile Cookie and form decoding.** Isolate repeated scans of plain
  fields. Keep PHP input filters, escaping, duplicate precedence, nested
  variables and input limits intact. Benchmark with parsing enabled on both
  sides. Stop if the change needs a second parser or shows only noisy gains.

### Validation and deferrals

The preliminary trials used the #6555 Release build, PHP 8.5 NTS, one BASE
worker, 64 HTTP/1.1 keep-alive connections on loopback and compression off.
Repeat with matched Release builds, warm up, alternate baseline and candidate
order and retain per-round throughput, p99, CPU per request and peak memory.
Run focused regression tests and compare the response bytes. Recheck noisy
results before accepting a change. Defer changes that regress common traffic
or require broad infrastructure for marginal gains.

Revisit pipeline compaction only with evidence of batched traffic. Leave
default buffer sizing, coroutine and object pooling, parser consolidation
and a new vectored server send API outside this round.
