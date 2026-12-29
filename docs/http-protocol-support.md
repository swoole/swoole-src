# HTTP protocol support

This document describes HTTP protocol support and implementation limits in Swoole.
Branch-specific descriptions refer to the implementation on each branch, not all
previously released versions.

| Branch | HTTP/1 request trailers | HTTP/2 request trailers |
| --- | --- | --- |
| `master` | Silently discarded | Exposed separately through `Request::$trailer` |
| `6.1`, `6.2` | Silently discarded | Silently discarded; no `Request::$trailer` property is added |

## Repeated request headers

On `master`, HTTP/1.x and HTTP/2 use the same insertion rules for ordinary
request headers exposed through `Swoole\Http\Request::$header`. Names are
case-insensitive and stored in lowercase.

### Headers exposed as single values

Send each of the following headers at most once when using Swoole. Their values
are exposed as strings, and repeated values are not preserved as arrays:

| Header | PHP array key |
| --- | --- |
| `Host` | `host` |
| `User-Agent` | `user-agent` |
| `Accept` | `accept` |
| `Content-Type` | `content-type` |
| `Content-Length` | `content-length` |
| `Authorization` | `authorization` |
| `Connection` | `connection` |
| `Accept-Encoding` | `accept-encoding` |

When a request with repeated fields in this table is accepted, the last value
replaces earlier values in `$request->header`. Normal protocol and framing
validation still applies; the storage rule does not make an otherwise invalid
request acceptable. In HTTP/2, `:authority` is exposed as `host`, and
connection-specific fields such as `Connection` must not be sent.
[RFC 9113 §8.2.2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.2)

This table describes Swoole's PHP representation, rather than an HTTP-wide ban
on repeating all these fields. For list-valued fields such as `Accept` and
`Accept-Encoding`, send all choices in one comma-separated field value, such as
`Accept: application/json, text/plain`. This preserves every choice in the
single string exposed to PHP.
[RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3)

### Custom headers and Cookie

Other ordinary request headers are strings when received once and ordered
arrays when repeated. This applies to custom metadata names with or without an
`X-` prefix. For example:

```http
X-Metadata: first
x-metadata: second
```

```php
$request->header['x-metadata']; // ['first', 'second']
```

Repeated `Cookie` fields have a protocol-specific representation: HTTP/1.x
preserves them as an array in `$request->header['cookie']`, while HTTP/2 joins
them into one string with `; ` separators. With normal Cookie parsing enabled,
both protocols also expose parsed cookie values through `$request->cookie`.
[RFC 9113 §8.2.3](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.3)

These rules apply to `Swoole\Http\Server` and `Swoole\Coroutine\Http\Server`;
HTTP/1 requests parsed with `Swoole\Http\Request::create()->parse()` use the
same storage rules. This change does not apply to `6.1` or `6.2`.

## WebSocket application completion

If the peer must finish processing messages before disconnecting, exchange an
application completion request and acknowledgement before initiating WebSocket
closure. See [WebSocket usage and boundaries](websocket.md#closing-after-application-work-completes) for the
recommended sequence and the distinction between business completion, accepted
sends and connection closure.

## HTTP client response decompression

The coroutine HTTP client supports automatic decompression of a single content
coding. Multiple codings, including `Content-Encoding: gzip, gzip`, are not
supported with automatic decompression enabled. See
[Coroutine HTTP client response bodies](http-client-response-body.md) for error
behavior and receiving the original encoded data with `body_decompression=false`.

## Multipart form-data uploads

The coroutine HTTP client can combine `setData(array)` fields with `addFile()`
and `addData()` upload parts in one request. See
[Coroutine HTTP client request bodies](http-client-request-body.md) for format
selection, replacement and append rules, and the handling of raw strings with
pending upload parts.

### Reserved part header

`Swoole-Upload-File` is reserved for Swoole's internal upload processing. Clients
must not include this header in any part of a `multipart/form-data` request.
Header names are matched case-insensitively, including when split across reads.

During HTTP/1 upload preprocessing, Swoole rejects a request containing this part
header with `400 Bad Request`, rather than forwarding it to the application.
Client-supplied values are never trusted as paths to uploaded files.

This restriction concerns multipart part headers. A form field named
`Swoole-Upload-File`, or the same text in an uploaded file's contents, does not
constitute this reserved header. Clients should send file metadata through
`Content-Disposition` and the file contents in the part body.

## HTTP/1

### Closing a connection from the application

On an otherwise persistent HTTP/1 connection, an application that sets the
response header `Connection: close` is responsible for initiating transport
shutdown. Use `$server->close($req->fd)` with `Swoole\Http\Server`, or
`$res->close()` with `Swoole\Coroutine\Http\Server`, when the application is
ready to close the connection.

`end()` can succeed while response bytes are still queued in Swoole or in the
kernel. The default `Server::close()` path drains output already queued in
Swoole before closing the socket. Delivery to the client depends on the TCP
connection. A full close with unread incoming bytes, such as part of an upload
or a pipelined request, can cause a TCP reset and prevent the client from
reading the complete response.

When a client receives `Connection: close`, it stops sending further requests
on that connection and closes its side after reading the complete final
response. A client can determine completion from framing such as
`Content-Length` or chunked encoding. For a close-delimited response, it needs
EOF from the server to determine that the response has ended.
[RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3)

For applications that control the transport directly, HTTP/1.1 describes a
staged TCP shutdown that closes the write side first and leaves time to drain
the read side before the final close. [RFC 9112 §9.6](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.6)

### Request trailers

Swoole does not support exposing HTTP/1 request trailers to PHP applications.
For chunked requests, Swoole consumes the trailer section to finish parsing the
request, then silently discards its fields. No warning is emitted.

Trailer fields are not added to `Swoole\Http\Request::$header` and do not
participate in Cookie, Content-Type, form, file-upload, protocol-upgrade, or
response-compression processing. Their presence alone does not cause a
`400 Bad Request` response; normal request-framing validation still applies.
Applications must not rely on HTTP/1 request trailers to supply request metadata.

On `master`, `Swoole\Http\Request::$trailer` remains `null` for HTTP/1 requests.
On `6.1` and `6.2`, this property is not introduced.

This behavior applies to `Swoole\Http\Server`, `Swoole\Coroutine\Http\Server`,
and requests parsed through `Swoole\Http\Request::create()->parse()`.

## HTTP/2

### Request header validation

On `master`, malformed HTTP/2 request headers are rejected before the request
callback runs. The server resets the affected stream with `PROTOCOL_ERROR` and
continues decoding its HPACK block so other streams retain the correct
compression state. Validation also applies to blocks split across HEADERS and
CONTINUATION frames.

Requests require exactly one `:method`, `:scheme`, and `:path`, except that
`CONNECT` requires `:method` and `:authority` and omits `:scheme` and `:path`.
Pseudo-headers must precede ordinary fields and cannot repeat. Methods are
case-sensitive: only `GET` and `HEAD` use the built-in static handler. For HTTP(S), `:path` starts with `/`,
except for `OPTIONS *`, and either `:authority` or `host` supplies the host.
When both are present, `:authority` supplies `$request->header['host']`.

Ordinary field names must be lowercase tokens. Field values cannot contain
CR, LF, NUL or other control characters except interior HTAB, or start/end with
SP or HTAB. Connection-specific fields (`connection`, `keep-alive`,
`proxy-connection`, `transfer-encoding`, and `upgrade`) are rejected; `te` may
contain only `trailers` (case-insensitive).
[RFC 9113 §8](https://www.rfc-editor.org/rfc/rfc9113.html#section-8)

### Client response length validation

On `master`, `Swoole\Coroutine\Http2\Client` checks declared response lengths
against DATA content bytes, excluding padding and before gzip decompression.
Excess content is rejected before decompression or buffering; a short response
is rejected when END_STREAM arrives, including through a trailing header block.
`recv()` or `read()` returns a response with
`SWOOLE_HTTP_CLIENT_ESTATUS_SERVER_RESET` and `SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR`.
The affected stream is reset, while other streams remain usable.

Content-Length must be a nonempty decimal value within the unsigned 64-bit
range. Repeated values must agree numerically. Invalid response header blocks
are fully HPACK-decoded before the stream is reset, preserving the connection's
compression state. Trailers cannot supply Content-Length or pseudo-headers.

HEAD, 204 and 304 responses can advertise a representation length without
sending content; this length is not compared to the received byte count, but
nonempty DATA is rejected. Successful CONNECT responses carry tunnel data:
the client ignores Content-Length and does not decompress the tunnel bytes.
CONNECT requests omit `:path` and `:scheme` and use `:authority` for the target.
[RFC 9113 §8.1.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1.1),
[RFC 9110 §9.3.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6)

### Server request length validation

On `master`, HTTP/2 servers compare Content-Length with the total DATA content
bytes, excluding padding. Excess content resets the stream immediately; a
short body resets it when END_STREAM arrives, including through trailers or
CONTINUATION. These malformed requests do not reach the application handler.
The reset uses PROTOCOL_ERROR and leaves other streams usable.

Repeated declarations must agree numerically. Conflicting header blocks are
fully HPACK-decoded before rejection to preserve compression state. A declared
length above the configured body limit retains the existing HTTP 413 response.
Content-Length received in trailers is stored separately in
`Swoole\Http\Request::$trailer`; it cannot replace an initial declaration or
affect body length validation.
[RFC 9113 §8.1.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1.1)

### Request trailers

On `master`, HTTP/2 request trailers are available through
`Swoole\Http\Request::$trailer`, separately from the initial request headers.
They do not replace initial headers or configure request-body parsing.

On `6.1` and `6.2`, HTTP/2 request trailer fields are silently discarded, and no
`Swoole\Http\Request::$trailer` property is introduced. This includes
`Content-Type`, `Cookie`, `Content-Length`, `Accept-Encoding`, pseudo-headers,
and custom fields. They cannot modify the request method, URI, initial headers,
cookies, response compression, or form and file-upload parsing.

Discarded trailer blocks are still HPACK-decoded to preserve the compression
state for subsequent requests on the same connection. When trailers end a
request, the buffered body is parsed using its initial headers before the
application handler runs. These rules also apply to blocks split across
CONTINUATION frames and to empty trailer blocks.

### Initial header processing

On all three branches, HTTP/2 body parsing is configured after the complete
initial header block has been received (`END_HEADERS`). For repeated
`Content-Type` fields, only the last value configures form or multipart parsing.
An earlier value does not initialize a multipart parser or override the final
value's parsing mode.

On `6.1` and `6.2`, processing of `Cookie`, `Content-Length`, and
`Accept-Encoding` is also deferred until the initial header block is complete.
Existing cookie exposure and Content-Length checks are retained; trailer values
do not participate in this processing.

## Coroutine HTTP client response header names

Response header names are always converted to lowercase, including cookies,
content codings, trailers and WebSocket handshake headers. The
`lowercase_header` option has been removed; supplying it cannot disable this
normalization.

## HTTP/2 response flow control

On `master`, response DATA is limited by both the connection send window and the
stream send window. A positive allowance can be used for a smaller DATA frame;
the sender waits only when either window has no available credit. WINDOW_UPDATE
adds credit, rather than replacing the current window. It grants receive
capacity for the opposite direction and has no separate ACK; a sender with no
credit waits for the peer's grant instead of sending WINDOW_UPDATE for itself. SETTINGS_INITIAL_WINDOW_SIZE
adjusts existing stream windows by the difference from the previous setting and
never changes the connection window. A stream window can become negative after
a settings reduction; the sender preserves that debt until the peer grants
enough credit.

Each coroutine HTTP/2 connection has one receive coroutine. Request coroutines
wait for window credit without holding the connection write lock, so the receiver
can continue processing WINDOW_UPDATE, PING and stream resets. Headers, trailers,
control frames and an empty DATA frame carrying END_STREAM can still be sent
when DATA credit is exhausted. Built-in static responses on an asynchronous
server use an internal writer coroutine. With `enable_coroutine=false`, user
callbacks still run outside a coroutine. `end()` responses with a body and `sendfile()`
transfers can be accepted by an internal writer that retains the response and
its body/file until it finishes or times out; `true` reports acceptance, rather
than delivery to the peer. Further writes to that response are rejected. Header and trailer values are
converted on the caller's stack and retained as a snapshot, so conversion
exceptions remain catchable by that callback and later property mutations do
not change queued fields. A
synchronous `write()` cannot suspend. It accepts the entire chunk, or returns
`false` without submitting any DATA from that call. Both the stream and connection
must have enough credit for the whole chunk; insufficient credit reports
`SWOOLE_ERROR_OUTPUT_SEND_YIELD`. After the peer grants credit, the application
can retry the same chunk without duplicating a prefix. The complete DATA batch,
including its frame headers, must also fit the PROCESS server's
`buffer_output_size`. Response headers may already have been sent when output
backpressure rejects the DATA batch. Use coroutine callbacks for streaming
writes that need to wait for credit or output capacity.

An application `goaway()` stops accepting new requests while existing streams
continue to receive DATA, trailers, SETTINGS and WINDOW_UPDATE. Ignored new
streams still update the HPACK decoder and consume connection receive credit,
so they cannot desynchronize existing requests. The connection closes after
its existing responses finish, or when a send deadline expires.

`Response::reset()` sends RST_STREAM for one response and leaves the connection
open for other streams. The error code defaults to `SWOOLE_HTTP2_ERROR_INTERNAL_ERROR`.
Values outside the unsigned 32-bit range (0 through 4294967295) raise `ValueError`.

On the coroutine server and in asynchronous server coroutine callbacks with
`send_yield` enabled, `reset()` removes the stream first and waits within the
send deadline for output buffer space and any earlier header blocks. If sending
RST_STREAM fails after removal, Swoole closes the connection. Canceling the wait
forces an immediate close even when output is still queued.

On the asynchronous server outside a coroutine or with `send_yield` disabled,
`reset()` cannot wait. If the output buffer is full or an earlier header block
is waiting, it returns false and the response stays writable. After `goaway()`,
the connection closes once the last stream and any pending resets finish.

A coroutine HTTP server applies its `write_timeout` setting to accepted sockets.
One `write()`, `end()` or `sendfile()` operation shares a deadline across waiting
for the write lock, window credit and socket capacity. The asynchronous server
uses `send_timeout` for its HTTP/2 sends. A nonpositive timeout uses a finite
60-second HTTP/2 send deadline. Unrelated PINGs and other streams do not renew a
blocked operation's deadline.

Concurrent operations keep independent deadlines, including operations on the
same response. The coroutine server captures the configured write timeout once
per HTTP/2 connection; another stream's temporary socket timeout does not shorten
a new operation's budget.

When the deadline expires, the server terminates the connection and releases its
waiting senders. It attempts GOAWAY with NO_ERROR and timeout debug information
when the output is at a complete-frame boundary. This final write is limited to
100 milliseconds. If another writer owns the socket, a frame has only been
partially transmitted, or the socket cannot send the final frame, the server
closes the connection without guaranteeing delivery of GOAWAY.
