--TEST--
swoole_http2_client_coro: closing the socket from another coroutine interrupts a pending recv
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http2\Client;
use Swoole\Coroutine\Socket;
use Swoole\Http2\Request;

Assert::setThrowException(true);

function readFrame(Socket $peer, int $type): array
{
    $header = $peer->recvAll(9, 2);
    Assert::same(strlen($header), 9);
    Assert::same(ord($header[3]), $type);
    $length = unpack('N', "\0" . substr($header, 0, 3))[1];
    $data = $length ? $peer->recvAll($length, 2) : '';
    Assert::same(strlen($data), $length);
    return [unpack('N', substr($header, 5, 4))[1], ord($header[4]), $data];
}

function connectPeer(Client $client, Socket $listener): Socket
{
    Assert::true($client->connect());
    $peer = $listener->accept(2);
    Assert::true($peer instanceof Socket);
    Assert::same($peer->recvAll(24, 2), "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    readFrame($peer, 4);
    return $peer;
}

Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0) && $listener->listen());
    $client = new Client('127.0.0.1', $listener->getsockname()['port']);
    $peer = connectPeer($client, $listener);
    $id = $client->send(new Request());
    Assert::same(readFrame($peer, 1)[0], $id);
    Coroutine::create(function () use ($client) {
        Coroutine::sleep(0.05);
        Assert::true($client->socket->close());
    });
    Assert::false($client->recv(2));
    Assert::false($client->connected);
    $peer->close();
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE