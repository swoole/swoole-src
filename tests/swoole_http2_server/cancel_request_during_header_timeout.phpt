--TEST--
swoole_http2_server: a reset HEADERS write can time out without escaping the request catch
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

use Swoole\Coroutine\CanceledException;
use Swoole\Event;

const OUTPUT_BUFFER_SIZE = 16 * 1024 * 1024;

$pm = new ProcessManager;
$pm->setWaitTimeout(6);
$pm->parentFunc = function () use ($pm) {
    // Bound both transport queues so the response cannot finish before the reset is sent.
    $client = http2_test_open_request($pm->getFreePort(), '/', 0x7fffffff, 0x7fffffff, 4096);
    try {
        $pm->wait();
        fwrite($client, http2_test_frame(3, 0, 1, pack('N', 8)));
        // Only onClose wakes us: do not drain output before the pending HEADERS times out.
        $pm->wait();
        while (($data = fread($client, 8192)) !== false && $data !== '') {
        }
        Assert::true(feof($client));
    } finally {
        fclose($client);
        $pm->kill();
    }
};
$pm->childFunc = function () use ($pm) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set([
        'worker_num' => 1,
        'log_file' => '/dev/null',
        'open_http2_protocol' => true,
        'http2_cancel_on_stream_reset' => true,
        'http_compression' => false,
        'send_yield' => true,
        'send_timeout' => 2,
        'socket_buffer_size' => OUTPUT_BUFFER_SIZE,
        'kernel_socket_send_buffer_size' => 4096,
    ]);
    $server->on('WorkerStart', fn () => $pm->wakeup());
    $server->on('Close', function () use ($pm) {
        echo "connection closed\n";
        $pm->wakeup();
    });
    $server->on('Request', function ($request, $response) use ($pm, $server) {
        http2_test_fill_send_buffer($server, $request->fd);
        Assert::greaterThanEq($server->getClientInfo($request->fd)['send_queued_bytes'], OUTPUT_BUFFER_SIZE);
        Event::defer(fn () => $pm->wakeup());
        try {
            // An empty response waits only for HEADERS; no DATA frame or flow-control wait can mask this path.
            $response->end();
            Assert::true(false, 'expected cancellation for stream ' . $request->streamId);
        } catch (CanceledException $e) {
            Assert::same($e->getReason()['code'], 8);
            echo "request caught cancellation\n";
        }
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
request caught cancellation
connection closed
