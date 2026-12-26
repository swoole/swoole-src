--TEST--
swoole_http2_server: send header blocks in encoding order while one waits for output buffer space
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

use Swoole\Coroutine;
use Swoole\Event;
use Swoole\Timer;

const BUFFER_SIZE = 1024 * 1024;
const READ_SIZE = 128 * 1024;

// Stream 1's HEADERS wait for output buffer space. The client then reads until the server accepts new sends again
// while stream 1's HEADERS still wait. Returns the client and the bytes it has read.
function wait_with_headers_pending(ProcessManager $pm, Swoole\Atomic $pending, string $path = '/a'): array
{
    // Keep the receive window smaller than the output queue, but large enough to drain without tiny-window delays.
    $socket = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
    Assert::true(socket_set_option($socket, SOL_SOCKET, SO_RCVBUF, 64 * 1024));
    Assert::true(socket_connect($socket, '127.0.0.1', $pm->getFreePort()));
    $client = socket_export_stream($socket);
    stream_set_timeout($client, 5);
    $data = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" . http2_test_frame(SWOOLE_HTTP2_TYPE_SETTINGS, 0, 0)
        . http2_test_request_headers(1, $path);
    Assert::same(fwrite($client, $data), strlen($data));
    Assert::true($pm->wait());
    // Free enough space for new sends while leaving most of the output queue blocked. Reading a whole queue could
    // drain it in one writable callback, making the timer miss the nonempty state after vectored writes.
    $read = http2_test_read_exact($client, READ_SIZE);
    Assert::same(strlen($read), READ_SIZE);
    Assert::true($pending->wait(10));
    return [$client, $read];
}

// Parses the output from the start. Returns the stream IDs of HEADERS frames (and "<id>:rst" for RST_STREAM) in
// arrival order, and whether both streams finished before the connection closed.
function read_header_order($client, string $buffer): array
{
    $order = [];
    $ended = [];
    while (count($ended) < 2) {
        if (strlen($buffer) >= 9 && strlen($buffer) >= 9 + ($length = unpack('N', "\0" . substr($buffer, 0, 3))[1])) {
            $type = ord($buffer[3]);
            $id = unpack('N', substr($buffer, 5, 4))[1] & 0x7FFFFFFF;
            if ($type === SWOOLE_HTTP2_TYPE_HEADERS) {
                $order[] = $id;
            } elseif ($type === SWOOLE_HTTP2_TYPE_RST_STREAM) {
                $order[] = "{$id}:rst";
                $ended[$id] = true;
            }
            if (in_array($type, [SWOOLE_HTTP2_TYPE_DATA, SWOOLE_HTTP2_TYPE_HEADERS], true) && (ord($buffer[4]) & 0x1)) {
                $ended[$id] = true;
            }
            $buffer = substr($buffer, 9 + $length);
            continue;
        }
        $data = @fread($client, 65536);
        if ($data === false || $data === '') {
            Assert::false(stream_get_meta_data($client)['timed_out']);
            break;
        }
        $buffer .= $data;
    }
    return [$order, count($ended) === 2];
}

$pm = new ProcessManager();
$pending = new Swoole\Atomic();
$pm->parentFunc = function () use ($pm, $pending) {
    try {
        // Stream 1's trailers follow stream 3's HEADERS without another full buffer
        [$client, $read] = wait_with_headers_pending($pm, $pending);
        $request = http2_test_request_headers(3, '/b');
        Assert::same(fwrite($client, $request), strlen($request));
        Assert::true($pm->wait());
        Assert::same(read_header_order($client, $read), [[1, 3, 1], true]);
        fclose($client);
        Assert::true($pm->wait());

        // A 413 from the request parser can't wait for its turn, so the connection closes
        [$client, $read] = wait_with_headers_pending($pm, $pending);
        $upload = http2_test_frame(SWOOLE_HTTP2_TYPE_HEADERS, 0x4, 3, "\x83\x86\x01\x09localhost\x04\x07/upload\x5c\x06131072");
        Assert::same(fwrite($client, $upload), strlen($upload));
        // Reading before the server closes could empty the buffer and let stream 1's HEADERS go first
        Assert::true($pm->wait());
        Assert::same(read_header_order($client, $read), [[], false]);
        fclose($client);

        // Canceling a header block that waits for its turn closes the connection
        [$client, $read] = wait_with_headers_pending($pm, $pending);
        $request = http2_test_request_headers(3, '/canceled');
        Assert::same(fwrite($client, $request), strlen($request));
        Assert::true($pm->wait());
        Assert::same(read_header_order($client, $read), [[], false]);
        fclose($client);

        // Resetting stream 1 while its HEADERS wait sends RST_STREAM after HEADERS and lets stream 3 finish
        [$client, $read] = wait_with_headers_pending($pm, $pending, '/a-reset');
        $request = http2_test_request_headers(3, '/reset');
        Assert::same(fwrite($client, $request), strlen($request));
        Assert::true($pm->wait());
        Assert::same(read_header_order($client, $read), [[1, '1:rst', 3], true]);
        fclose($client);
        Assert::true($pm->wait());
    } finally {
        $pm->kill();
    }
};
$pm->childFunc = function () use ($pm, $pending) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set([
        'worker_num' => 1,
        'log_file' => '/dev/null',
        'open_http2_protocol' => true,
        'http_compression' => false,
        'package_max_length' => 64 * 1024,
        'send_yield' => true,
        'socket_buffer_size' => BUFFER_SIZE,
        'kernel_socket_send_buffer_size' => 4096,
    ]);
    $first = null;
    $server->on('WorkerStart', fn () => $pm->wakeup());
    $server->on('Close', fn () => $pm->wakeup());
    $server->on('Request', function ($request, $response) use ($pm, $server, $pending, &$first) {
        switch ($request->server['request_uri']) {
            case '/a':
            case '/a-reset':
                http2_test_fill_send_buffer($server, $request->fd);
                Event::defer(function () use ($pm, $server, $request, $pending) {
                    $pm->wakeup();
                    // New sends are accepted below the limit, while HEADERS waiting for space resume only once empty
                    // Separate signals prevent this notification from coalescing with the preceding wakeup.
                    Timer::tick(1, function ($timer) use ($pending, $server, $request) {
                        $queued = $server->getClientInfo($request->fd)['send_queued_bytes'] ?? 0;
                        if ($queued > 0 && $queued < BUFFER_SIZE) {
                            Timer::clear($timer);
                            $pending->wakeup();
                        }
                    });
                });
                if ($request->server['request_uri'] === '/a-reset') {
                    $first = $response;
                    Assert::false($response->write('A'));
                } else {
                    $response->trailer('x-trailer', 'a');
                    $response->end('A');
                }
                break;
            case '/b':
                Event::defer(fn () => $pm->wakeup());
                Assert::true($response->end('B'));
                break;
            case '/canceled':
                $cid = Coroutine::getCid();
                Event::defer(fn () => Coroutine::cancel($cid));
                Assert::false($response->end('C'));
                Assert::same(swoole_last_error(), SWOOLE_ERROR_CO_CANCELED);
                break;
            case '/reset':
                Event::defer(fn () => $pm->wakeup());
                $saved = $first;
                $first = null;
                Assert::true($saved->reset());
                Assert::true($response->end('OK'));
                break;
        }
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
