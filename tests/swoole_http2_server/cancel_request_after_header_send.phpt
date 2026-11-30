--TEST--
swoole_http2_server: clear the header wait registration before a later stream reset
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

use Swoole\Coroutine;
use Swoole\Coroutine\CanceledException;
use Swoole\Event;

$pm = new ProcessManager();
$pm->setWaitTimeout(5);
$pm->parentFunc = function () use ($pm) {
    try {
        $peer = new Http2FlowPeer($pm->getFreePort());
        $peer->request(1, '/');
        // The encoded response header is waiting behind the filled output buffer.
        Assert::true($pm->wait());
        $peer->bytes(1, 5);
        // The writer has returned and the request coroutine is now sleeping.
        Assert::true($pm->wait());
        $peer->send(SWOOLE_HTTP2_TYPE_RST_STREAM, 0, 1, pack('N', 8));
        Assert::true($pm->wait());
        // Cancellation did not corrupt the connection or leave another writer waiting.
        $peer->request(3, '/healthy');
        while (!isset($peer->ended[3])) {
            $peer->read();
        }
        Assert::same($peer->bodies[3], 'OK');
        $peer->close();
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
        'http2_cancel_on_stream_reset' => true,
        'http_compression' => false,
        'send_yield' => true,
        'send_timeout' => 3,
    ]);
    $server->on('WorkerStart', fn () => $pm->wakeup());
    $server->on('Request', function ($request, $response) use ($pm, $server) {
        if ($request->server['request_uri'] === '/healthy') {
            Assert::true($response->end('OK'));
            return;
        }
        http2_test_fill_send_buffer($server, $request->fd);
        Event::defer(fn () => $pm->wakeup());
        Assert::true($response->write('ready'));
        $pm->wakeup();
        try {
            Coroutine::sleep(60);
            Assert::true(false, 'expected cancellation after the header was sent');
        } catch (CanceledException $e) {
            Assert::same($e->getReason()['code'], 8);
            $pm->wakeup();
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
