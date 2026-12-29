--TEST--
swoole_windows: an idle proxy handshake waits for IOCP readiness and releases the poll on timeout
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\Client;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    $port = $listener->getsockname()['port'];
    foreach (['timeout', 'ready', 'eof'] as $case) {
        $timeout = $case === 'timeout' ? 0.3 : 3;
        $client = new Client(SWOOLE_SOCK_TCP);
        $client->set(['http_proxy_host' => '127.0.0.1', 'http_proxy_port' => $port, 'timeout' => $timeout]);
        $result = new Channel(1);
        $cid = Coroutine::create(function () use ($client, $timeout, $result) {
            $ok = $client->connect('proxy-target.test', 443, $timeout);
            $result->push([$ok, $client->errCode]);
        });

        $peer = $listener->accept(2);
        Assert::isInstanceOf($peer, Socket::class);
        $request = '';
        while (!str_contains($request, "\r\n\r\n")) {
            $chunk = $peer->recv(4096, 2);
            Assert::notEmpty($chunk);
            $request .= $chunk;
        }
        // Let the CONNECT send completion run before checking the idle read waiter.
        Coroutine::sleep(0.02);
        $socket = $client->exportSocket();
        Assert::same($socket->getBoundCid(SWOOLE_EVENT_READ), $cid);
        Assert::same(Coroutine::stats()['iocp_blocking_task_num'], 1);
        if ($case === 'ready') {
            $peer->sendAll("HTTP/1.1 200 OK\r\n");
            Coroutine::sleep(0.02);
            $peer->sendAll("\r\nDATA");
            Assert::same($result->pop(2), [true, 0]);
            Assert::same($client->recv(), 'DATA');
        } elseif ($case === 'eof') {
            $peer->close();
            Assert::same($result->pop(2), [false, SWOOLE_ERROR_HTTP_PROXY_BAD_RESPONSE]);
        } else {
            Assert::same($result->pop(2), [false, SWOOLE_ERROR_HTTP_PROXY_HANDSHAKE_FAILED]);
        }
        if (!$peer->isClosed()) {
            $peer->close();
        }
        if (!$socket->isClosed()) {
            Assert::same($socket->getBoundCid(SWOOLE_EVENT_READ), 0);
            $socket->close();
        }
        // A timed-out poll can still have a cancellation packet queued.
        Coroutine::sleep(0.02);
        Assert::same(Coroutine::stats()['iocp_blocking_task_num'], 0);
    }
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
