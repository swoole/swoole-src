--TEST--
swoole_http_client_coro/websocket: preserve complete and partial first frames received with the handshake
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Socket;
use Swoole\WebSocket\Frame;

Assert::setThrowException(true);

function checkUpgradePrefix(string $frames, int $prefix, array $expected): void
{
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    $release = new Channel(1);
    $done = new Channel(1);
    Coroutine::create(function () use ($listener, $release, $done, $frames, $prefix) {
        $peer = $listener->accept(2);
        Assert::isInstanceOf($peer, Socket::class);
        try {
            $request = '';
            while (!str_contains($request, "\r\n\r\n")) {
                $part = $peer->recv(8192, 2);
                Assert::notEmpty($part);
                $request .= $part;
            }
            Assert::same(preg_match('/Sec-WebSocket-Key: ([^\r\n]+)/i', $request, $matches), 1);
            $accept = base64_encode(sha1($matches[1] . '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', true));
            $response = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                . "Connection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n";
            $first = $response . substr($frames, 0, $prefix);
            Assert::same($peer->sendAll($first, 2), strlen($first));
            // The client must finish parsing the handshake before the remaining frame bytes are sent.
            Assert::true($release->pop(2));
            $remaining = substr($frames, $prefix);
            if ($remaining !== '') {
                Assert::same($peer->sendAll($remaining, 2), strlen($remaining));
            }
        } finally {
            $peer->close();
            $done->push(true);
        }
    });

    $client = new Client('127.0.0.1', $listener->getsockname()['port']);
    $client->set(['timeout' => 2]);
    try {
        Assert::true($client->upgrade('/'));
        $release->push(true);
        foreach ($expected as $payload) {
            $frame = $client->recv(2);
            Assert::isInstanceOf($frame, Frame::class);
            Assert::same($frame->data, $payload);
        }
    } finally {
        $client->close();
        Assert::true($done->pop(2));
        $listener->close();
    }
}

Coroutine\run(function () {
    foreach ([0, 1, 2, 3] as $prefix) {
        checkUpgradePrefix("\x81\x01Z", $prefix, ['Z']);
    }
    checkUpgradePrefix("\x81\x00", 2, ['']);
    checkUpgradePrefix("\x81\x01Z\x81\x01Q", 6, ['Z', 'Q']);
});
echo "DONE\n";
?>
--EXPECT--
DONE
