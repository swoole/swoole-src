--TEST--
swoole_http2_server: coroutines writing the same response each keep their own send deadline
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Event;

const SEND_TIMEOUT = 2;

$pm = new ProcessManager();
$pm->parentFunc = function () use ($pm) {
    try {
        $peer = new Http2FlowPeer($pm->getFreePort(), 100);
        $peer->request(1, '/');
        Assert::true($pm->wait());
        $started = microtime(true);
        // The first write finishes, and the second sends what its credit allows
        $peer->bytes(1, 100);
        // After the first write's deadline, before the second's
        usleep(max(0, (int) (($started + SEND_TIMEOUT * 0.75 - microtime(true)) * 1000000)));
        $peer->update(1, 100);
        while (!isset($peer->ended[1])) {
            Assert::notSame($peer->read()['type'], SWOOLE_HTTP2_TYPE_GOAWAY);
        }
        // Concurrent writes may resume in either order; A can split B's DATA frames.
        $body = $peer->bodies[1];
        Assert::same($body[0], 'x');
        Assert::same(substr($body, -1), 'C');
        Assert::same(substr_count($body, 'A'), 1);
        Assert::same(str_replace('A', '', $body), 'x' . str_repeat('B', 100) . 'C');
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
        'http_compression' => false,
        'send_yield' => true,
        'send_timeout' => SEND_TIMEOUT,
    ]);
    $server->on('WorkerStart', fn () => $pm->wakeup());
    $server->on('Request', function ($request, $response) use ($pm, $server) {
        Assert::true($response->write('x'));
        http2_test_fill_send_buffer($server, $request->fd);
        $written = new Channel(1);
        // Starts halfway through the first write's deadline, then waits for output space and for credit
        Coroutine::create(function () use ($pm, $response, $written) {
            Coroutine::sleep(SEND_TIMEOUT / 2);
            Event::defer(fn () => $pm->wakeup());
            Assert::true($response->write(str_repeat('B', 100)));
            $written->push(true);
        });
        Assert::true($response->write('A'));
        Assert::true($written->pop());
        Assert::true($response->end('C'));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
