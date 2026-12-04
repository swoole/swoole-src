# Performance optimization plan

This document tracks evaluated performance work that is not enabled by the
current implementation. Planned items require separate implementation review,
regression tests and measurements before adoption.

## Bounded prefetch for fixed-length framing

**Status:** deferred; excluded from Swoole 6.3.1. No delivery version is assigned.

**Origin:** the length-framing performance suggestion in
[#6460](https://github.com/swoole/swoole-src/issues/6460).

### Motivation and scope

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

### Design constraints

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

### Evidence required before implementation is accepted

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
