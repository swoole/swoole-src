--TEST--
swoole_http2_server_coro: a response started while another stream sends keeps its own write deadline
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

const WRITE_TIMEOUT = 3;

function send_window_update($client, int $streamId, int $increment): void
{
    $frame = http2_test_frame(SWOOLE_HTTP2_TYPE_WINDOW_UPDATE, 0, $streamId, pack('N', $increment));
    Assert::same(fwrite($client, $frame), strlen($frame));
}

// Returns the stream's DATA once it ends, or null if the connection goes away first
function read_stream($client, int $streamId): ?string
{
    $body = '';
    while (($frame = http2_test_read_frame($client)) !== false && $frame['type'] !== SWOOLE_HTTP2_TYPE_GOAWAY) {
        if ($frame['type'] === SWOOLE_HTTP2_TYPE_DATA && $frame['streamId'] === $streamId) {
            $body .= $frame['payload'];
            if ($frame['flags'] & 1) {
                return $body;
            }
        }
    }
    return null;
}

function wait_until(float $time): void
{
    usleep(max(0, (int) (($time - microtime(true)) * 1000000)));
}

$pm = new ProcessManager();
$pm->parentFunc = function () use ($pm) {
    try {
        // Small buffers, so /a's send waits for the client
        $socket = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
        Assert::true(socket_set_option($socket, SOL_SOCKET, SO_RCVBUF, 4096));
        Assert::true(socket_connect($socket, '127.0.0.1', $pm->getFreePort()));
        $client = socket_export_stream($socket);
        stream_set_timeout($client, 5);
        // No stream credit until the client grants it
        $data = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" . http2_test_frame(SWOOLE_HTTP2_TYPE_SETTINGS, 0, 0, pack('nN', 4, 0))
            . http2_test_frame(SWOOLE_HTTP2_TYPE_WINDOW_UPDATE, 0, 0, pack('N', 0x7fff0000))
            . http2_test_request_headers(1, '/a');
        Assert::same(fwrite($client, $data), strlen($data));
        Assert::true($pm->wait());
        $started = microtime(true);
        http2_test_wait_for_frame($client, SWOOLE_HTTP2_TYPE_HEADERS);

        // /a starts sending halfway through its deadline
        wait_until($started + WRITE_TIMEOUT / 2);
        send_window_update($client, 1, 1024 * 1024);
        http2_test_wait_for_frame($client, SWOOLE_HTTP2_TYPE_DATA);
        $request = http2_test_request_headers(3, '/b');
        Assert::same(fwrite($client, $request), strlen($request));
        Assert::true($pm->wait());
        $started = microtime(true);
        Assert::notNull(read_stream($client, 1));

        // After the deadline /b would have shared with /a, before its own
        wait_until($started + WRITE_TIMEOUT * 0.75);
        send_window_update($client, 3, 100);
        Assert::same(read_stream($client, 3), str_repeat('B', 100));
        fclose($client);
    } finally {
        $pm->kill();
    }
};
$pm->childFunc = function () use ($pm) {
    Swoole\Coroutine\run(function () use ($pm) {
        $server = new Swoole\Coroutine\Http\Server('127.0.0.1', $pm->getFreePort());
        $server->set([
            'open_http2_protocol' => true,
            'http_compression' => false,
            'write_timeout' => WRITE_TIMEOUT,
            'socket_buffer_size' => 4096,
        ]);
        $server->handle('/', function ($request, $response) use ($pm) {
            $pm->wakeup();
            if ($request->server['request_uri'] === '/a') {
                Assert::true($response->end(str_repeat('A', 1024 * 1024)));
            } else {
                Assert::true($response->end(str_repeat('B', 100)));
            }
        });
        Swoole\Event::defer(fn () => $pm->wakeup());
        $server->start();
    });
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
