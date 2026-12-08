--TEST--
swoole_client_coro: closing the socket property interrupts a pending recv
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Client;
use Swoole\Coroutine\Socket;

Assert::setThrowException(true);
Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0) && $listener->listen());
    $client = new Client(SWOOLE_SOCK_TCP);
    Assert::true($client->connect('127.0.0.1', $listener->getsockname()['port']));
    $peer = $listener->accept(2);
    Assert::notSame($peer, false);
    Coroutine::create(function () use ($client) {
        Coroutine::sleep(0.05);
        Assert::true($client->socket->close());
    });
    Assert::false($client->recv(2));
    Assert::same($client->errCode, SOCKET_ECANCELED);
    // close() finishes (and clears `connected`) after the cancelled recv() has resumed
    Coroutine::sleep(0.01);
    Assert::false($client->connected);
    $peer->close();
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE