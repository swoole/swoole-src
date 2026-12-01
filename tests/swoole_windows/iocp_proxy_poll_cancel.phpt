--TEST--
swoole_windows: cancel and close interrupt HTTP proxy response polling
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
    foreach (['coroutine', 'socket', 'close'] as $operation) {
        $listener = new Socket(AF_INET, SOCK_STREAM, 0);
        Assert::true($listener->bind('127.0.0.1', 0));
        Assert::true($listener->listen());
        $requestReceived = new Channel(1);
        $releasePeer = new Channel(1);
        $peerDone = new Channel(1);
        Coroutine::create(function () use ($listener, $requestReceived, $releasePeer, $peerDone) {
            $peer = $listener->accept(2);
            Assert::isInstanceOf($peer, Socket::class);
            $request = '';
            while (!str_contains($request, "\r\n\r\n")) {
                $chunk = $peer->recv(4096, 2);
                Assert::notEmpty($chunk);
                $request .= $chunk;
            }
            Assert::true(str_starts_with($request, 'CONNECT '));
            $requestReceived->push(true);
            // Keep the TCP connection open without supplying a proxy response.
            $releasePeer->pop(5);
            $peer->close();
            $peerDone->push(true);
        });

        $client = new Client(SWOOLE_SOCK_TCP);
        Assert::true($client->set([
            'timeout' => 5,
            'http_proxy_host' => '127.0.0.1',
            'http_proxy_port' => $listener->getsockname()['port'],
        ]));
        $finished = false;
        $result = new Channel(1);
        $cid = Coroutine::create(function () use ($client, $result, &$finished) {
            $connected = $client->connect('proxy-target.test', 443, 5);
            $error = $client->errCode;
            $finished = true;
            $result->push([$connected, $error]);
        });
        Assert::true($requestReceived->pop(2));
        $socket = $client->exportSocket();
        Assert::isInstanceOf($socket, Socket::class);
        // The peer can receive CONNECT before the client's send-completion packet is dispatched.
        $deadline = microtime(true) + 2;
        while (!$finished && $socket->getBoundCid(SWOOLE_EVENT_READ) !== $cid && microtime(true) < $deadline) {
            Coroutine::sleep(0.001);
        }
        Assert::same($socket->getBoundCid(SWOOLE_EVENT_READ), $cid);
        Assert::false($finished);
        if ($operation === 'coroutine') {
            Assert::true(Coroutine::cancel($cid));
        } elseif ($operation === 'socket') {
            Assert::true($socket->cancel(SWOOLE_EVENT_READ));
        } else {
            Assert::true($socket->close());
            Assert::true($socket->isClosed());
        }
        // These cancellation APIs resume the waiter; do not wait for its normal timeout to hide a failure.
        if ($operation !== 'close') {
            Assert::true($finished);
        }
        Assert::same($result->pop(2), [false, SWOOLE_ERROR_HTTP_PROXY_HANDSHAKE_FAILED]);
        Assert::true($finished);
        if (!$socket->isClosed()) {
            Assert::same($socket->getBoundCid(SWOOLE_EVENT_READ), 0);
            $socket->close();
        }
        $releasePeer->push(true);
        Assert::true($peerDone->pop(2));
        $listener->close();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
