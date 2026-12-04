--TEST--
swoole_http2_server: a reset follows HEADERS that are waiting for output buffer space
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

use Swoole\Event;
use Swoole\Timer;

const BUFFER_SIZE = 64 * 1024;

$pm = new ProcessManager();
$pm->parentFunc = function () use ($pm) {
    try {
        // Small buffers, so the server's output fills while the client isn't reading
        $socket = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
        Assert::true(socket_set_option($socket, SOL_SOCKET, SO_RCVBUF, 4096));
        Assert::true(socket_connect($socket, '127.0.0.1', $pm->getFreePort()));
        $client = socket_export_stream($socket);
        stream_set_timeout($client, 5);
        $data = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" . http2_test_frame(SWOOLE_HTTP2_TYPE_SETTINGS, 0, 0)
            . http2_test_request_headers(1, '/a');
        Assert::same(fwrite($client, $data), strlen($data));
        Assert::true($pm->wait());
        $buffer = http2_test_read_exact($client, BUFFER_SIZE);
        Assert::true($pm->wait());
        $request = http2_test_request_headers(3, '/reset');
        Assert::same(fwrite($client, $request), strlen($request));
        Assert::true($pm->wait());

        // Parse the output from the start until stream 3 ends
        $frames = [];
        while (!in_array([3, 'end'], $frames, true)) {
            if (strlen($buffer) >= 9 && strlen($buffer) >= 9 + ($length = unpack('N', "\0" . substr($buffer, 0, 3))[1])) {
                $type = ord($buffer[3]);
                $id = unpack('N', substr($buffer, 5, 4))[1] & 0x7FFFFFFF;
                if ($id === 1) {
                    $frames[] = [1, $type];
                } elseif ($id === 3 && in_array($type, [SWOOLE_HTTP2_TYPE_DATA, SWOOLE_HTTP2_TYPE_HEADERS], true) && (ord($buffer[4]) & 0x1)) {
                    $frames[] = [3, 'end'];
                }
                $buffer = substr($buffer, 9 + $length);
                continue;
            }
            $data = @fread($client, 65536);
            if ($data === false || $data === '') {
                break;
            }
            $buffer .= $data;
        }
        Assert::same($frames, [[1, SWOOLE_HTTP2_TYPE_HEADERS], [1, SWOOLE_HTTP2_TYPE_RST_STREAM], [3, 'end']]);
        fclose($client);
    } finally {
        $pm->kill();
    }
};
$pm->childFunc = function () use ($pm) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set([
        'worker_num' => 1,
        'log_file' => '/dev/null',
        'open_http2_protocol' => true,
        'http_compression' => false,
        'send_yield' => true,
        'socket_buffer_size' => BUFFER_SIZE,
        'kernel_socket_send_buffer_size' => 4096,
    ]);
    $first = null;
    $server->on('WorkerStart', fn () => $pm->wakeup());
    $server->on('Request', function ($request, $response) use ($pm, $server, &$first) {
        if ($request->server['request_uri'] === '/a') {
            $first = $response;
            http2_test_fill_send_buffer($server, $request->fd);
            Event::defer(function () use ($pm, $server, $request) {
                $pm->wakeup();
                // New sends are accepted below the limit, while HEADERS waiting for space resume only once empty
                Timer::tick(1, function ($timer) use ($pm, $server, $request) {
                    $queued = $server->getClientInfo($request->fd)['send_queued_bytes'] ?? 0;
                    if ($queued > 0 && $queued < BUFFER_SIZE) {
                        Timer::clear($timer);
                        $pm->wakeup();
                    }
                });
            });
            Assert::false($response->write('A'));
            return;
        }
        Event::defer(fn () => $pm->wakeup());
        Assert::true($first->reset());
        Assert::true($response->end('OK'));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
