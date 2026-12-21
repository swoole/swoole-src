--TEST--
swoole_socket_coro: recvmsg waits for datagrams, preserves the peer and handles empty and truncated payloads
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

Coroutine\run(function () {
    $server = new Socket(AF_INET, SOCK_DGRAM);
    $client = new Socket(AF_INET, SOCK_DGRAM);
    Assert::true($server->bind('127.0.0.1', 0));
    Assert::true($client->bind('127.0.0.1', 0));
    $port = $server->getsockname()['port'];

    $request = ['buffer_size' => 8, 'controllen' => 0];
    $msg = $request;
    $sent = new Coroutine\Channel(1);
    Coroutine::create(function () use ($client, $port, $sent) {
        Coroutine::sleep(0.01);
        Assert::same($client->sendto('127.0.0.1', $port, "a\0b"), 3);
        $sent->push(true);
    });
    Assert::same($server->recvmsg($msg, 0, 2), 3);
    // IOCP can complete the receive before the sender resumes.
    Assert::true($sent->pop(2));
    Assert::same($msg['iov'], ["a\0b"]);
    Assert::same($msg['name'], $client->getsockname());
    Assert::same($msg['flags'], 0);
    Assert::same($msg['control'], []);

    Assert::same($client->sendto('127.0.0.1', $port, ''), 0);
    $msg = $request;
    Assert::same($server->recvmsg($msg, 0, 2), 0);
    Assert::same($msg['iov'], ['']);
    Assert::same($msg['name'], $client->getsockname());

    $msg = $request;
    $flags = PHP_OS_FAMILY === 'Linux' ? MSG_TRUNC : 0;
    Assert::same($client->sendto('127.0.0.1', $port, '1234567890'), 10);
    Assert::same($server->recvmsg($msg, $flags, 2), $flags ? 10 : 8);
    Assert::same($msg['iov'], ['12345678']);
    Assert::same($msg['flags'] & MSG_TRUNC, MSG_TRUNC);
    Assert::same($request, ['buffer_size' => 8, 'controllen' => 0]);
});
echo "OK\n";
?>
--EXPECT--
OK
