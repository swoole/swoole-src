--TEST--
swoole_socket_coro: clear stale errCode before starting a new socket operation
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Socket;
use Swoole\Coroutine\System;

Assert::setThrowException(true);

function connectPair(Socket $listener, array $protocol = []): array
{
    $client = new Socket(AF_INET, SOCK_STREAM, 0);
    if ($protocol !== []) {
        Assert::true($client->setProtocol($protocol));
    }
    Assert::true($client->connect('127.0.0.1', $listener->getsockname()['port'], 2));
    $peer = $listener->accept(2);
    Assert::true($peer instanceof Socket);
    return [$client, $peer];
}

Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0) && $listener->listen());

    // 1. Immediate TCP reset after a read timeout must report ECONNRESET, not stale ETIMEDOUT.
    [$client, $peer] = connectPair($listener);
    Assert::false($client->recv(1024, 0.03));
    Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    Assert::same($client->errMsg, swoole_strerror(SOCKET_ETIMEDOUT));
    Assert::true($peer->setOption(SOL_SOCKET, SO_LINGER, ['l_onoff' => 1, 'l_linger' => 0]));
    $peer->close();
    Assert::same(System::waitEvent($client->fd, SWOOLE_EVENT_READ, 1), SWOOLE_EVENT_READ);
    Assert::false($client->recv(1024, 0.5));
    Assert::same($client->errCode, SOCKET_ECONNRESET);
    Assert::same($client->errMsg, swoole_strerror(SOCKET_ECONNRESET));
    $client->close();

    // 2. Immediate EPIPE on send() after shutdown(STREAM_SHUT_WR) and a read timeout.
    [$client, $peer] = connectPair($listener);
    Assert::true($client->shutdown(STREAM_SHUT_WR));
    Assert::false($client->recv(1024, 0.03));
    Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    Assert::same($client->errMsg, swoole_strerror(SOCKET_ETIMEDOUT));
    Assert::false($client->send('ping', 0.5));
    Assert::same($client->errCode, SOCKET_EPIPE);
    Assert::same($client->errMsg, swoole_strerror(SOCKET_EPIPE));
    $peer->close();
    $client->close();

    // 3. Partial-body recvPacket() timeout followed by immediate peer EOF clears errCode and errMsg.
    [$client, $peer] = connectPair($listener, [
        'open_length_check' => true,
        'package_length_type' => 'N',
        'package_length_offset' => 0,
        'package_body_offset' => 4,
    ]);
    Assert::same($peer->sendAll(pack('N', 10) . 'abc', 2), 7);
    Assert::false($client->recvPacket(0.03));
    Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    Assert::same($client->errMsg, swoole_strerror(SOCKET_ETIMEDOUT));
    $peer->close();
    Assert::same(System::waitEvent($client->fd, SWOOLE_EVENT_READ, 1), SWOOLE_EVENT_READ);
    Assert::same($client->recvPacket(0.5), '');
    Assert::same($client->errCode, 0);
    Assert::same($client->errMsg, '');
    $client->close();

    // 4. Immediate full recvAll() success after a read timeout clears errCode and errMsg.
    [$client, $peer] = connectPair($listener);
    Assert::false($client->recv(1024, 0.03));
    Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    Assert::same($client->errMsg, swoole_strerror(SOCKET_ETIMEDOUT));
    Assert::same($peer->sendAll('x', 2), 1);
    Assert::same(System::waitEvent($client->fd, SWOOLE_EVENT_READ, 1), SWOOLE_EVENT_READ);
    Assert::same($client->recvAll(1, 0.5), 'x');
    Assert::same($client->errCode, 0);
    Assert::same($client->errMsg, '');
    $peer->close();
    $client->close();

    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
