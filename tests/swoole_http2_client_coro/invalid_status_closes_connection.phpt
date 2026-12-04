--TEST--
swoole_http2_client_coro: an invalid :status pseudo-header is a connection error
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http2\Client;
use Swoole\Coroutine\Socket;
use Swoole\Http2\Request;
use SwooleTest\Assert;

Assert::setThrowException(true);

function readPeerFrame(Socket $peer): array
{
    $header = $peer->recvAll(9, 2);
    Assert::same(strlen($header), 9);
    $length = unpack('N', "\0" . substr($header, 0, 3))[1];
    $payload = $length ? $peer->recvAll($length, 2) : '';
    return [ord($header[3]), unpack('N', substr($header, 5, 4))[1], $payload];
}

Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    // Literal :status (indexed name 8) with a value that is not a three-digit code.
    foreach (["1000", "20", "abc", ""] as $status) {
        $client = new Client('127.0.0.1', $listener->getsockname()['port']);
        Assert::true($client->connect());
        $peer = $listener->accept(2);
        Assert::isInstanceOf($peer, Socket::class);
        Assert::same($peer->recvAll(24, 2), "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        Assert::same(readPeerFrame($peer)[0], SWOOLE_HTTP2_TYPE_SETTINGS);
        Assert::same($peer->sendAll(http2_test_frame(4, 0, 0)), 9);
        $id = $client->send(new Request());
        Assert::greaterThan($id, 0);
        Assert::same(array_slice(readPeerFrame($peer), 0, 2), [SWOOLE_HTTP2_TYPE_HEADERS, $id]);

        $block = "\x08" . chr(strlen($status)) . $status;
        $frames = http2_test_frame(1, 5, $id, $block);
        Assert::same($peer->sendAll($frames), strlen($frames));
        Assert::false($client->recv(2));
        Assert::same($client->errCode, SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR, "status '{$status}'");
        Assert::false($client->connected);
        // The client must have told the peer why and closed the socket.
        do {
            [$type] = readPeerFrame($peer);
        } while ($type === SWOOLE_HTTP2_TYPE_SETTINGS);
        Assert::same($type, SWOOLE_HTTP2_TYPE_GOAWAY);
        Assert::same($peer->recv(1), '');
        $peer->close();
        $client->close();
    }
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
