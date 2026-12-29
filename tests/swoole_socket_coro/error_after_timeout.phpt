--TEST--
swoole_socket_coro: an immediate I/O failure reports its own error after a timeout
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;
use Swoole\Coroutine\System;

Co\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    $port = $listener->getsockname()['port'];

    foreach ([SOCKET_ECONNRESET, SOCKET_EPIPE] as $error) {
        $client = new Socket(AF_INET, SOCK_STREAM, 0);
        Assert::true($client->connect('127.0.0.1', $port, 2));
        $peer = $listener->accept(2);
        Assert::isInstanceOf($peer, Socket::class);
        if ($error === SOCKET_EPIPE) {
            Assert::true($client->shutdown(STREAM_SHUT_WR));
        }

        Assert::false($client->recv(1, 0.03));
        Assert::same($client->errCode, SOCKET_ETIMEDOUT);
        Assert::same($client->errMsg, swoole_strerror(SOCKET_ETIMEDOUT));

        if ($error === SOCKET_ECONNRESET) {
            Assert::true($peer->setOption(SOL_SOCKET, SO_LINGER, ['l_onoff' => 1, 'l_linger' => 0]));
            $peer->close();
            // Wait on the descriptor so recv() sees the reset without first suspending.
            Assert::same(System::waitEvent($client->fd, SWOOLE_EVENT_READ, 2), SWOOLE_EVENT_READ);
            Assert::false($client->recv(1, 1));
        } else {
            Assert::false($client->send('x', 1));
            $peer->close();
        }
        Assert::same($client->errCode, $error);
        Assert::same($client->errMsg, swoole_strerror($error));
        $lastError = swoole_last_error();
        Assert::notSame($lastError, 0);
        Assert::true($client->close());
        Assert::same(swoole_last_error(), $lastError);
        Assert::same($client->errCode, 0);
        Assert::same($client->errMsg, '');
    }
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
