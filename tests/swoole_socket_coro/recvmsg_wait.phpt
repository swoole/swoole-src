--TEST--
swoole_socket_coro: recvmsg timeout, cancellation, peek and socket reuse
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

Coroutine\run(function () {
    $server = new Socket(AF_INET, SOCK_DGRAM);
    Assert::true($server->bind('127.0.0.1', 0));
    $request = ['controllen' => 128];
    $msg = $request;
    Assert::false($server->recvmsg($msg, 0, 0.01));
    $timeout = $server->errCode;
    Assert::greaterThan($timeout, 0);
    Assert::same($msg, $request);

    if (defined('MSG_DONTWAIT') && MSG_DONTWAIT) {
        Assert::false($server->recvmsg($msg, MSG_DONTWAIT, 1));
        Assert::same($server->errCode, SOCKET_EAGAIN);
        Assert::same($msg, $request);
    }

    $done = new Channel(1);
    Coroutine::create(function () use ($server, $request, $done) {
        $msg = $request;
        Assert::false($server->recvmsg($msg, 0, 2));
        Assert::same($msg, $request);
        $done->push($server->errCode);
    });
    Assert::true($server->cancel());
    $cancelled = $done->pop(2);
    Assert::greaterThan($cancelled, 0);
    Assert::notSame($cancelled, $timeout);

    $client = new Socket(AF_INET, SOCK_DGRAM);
    Assert::same($client->sendto('127.0.0.1', $server->getsockname()['port'], 'ok'), 2);
    foreach ([MSG_PEEK, 0] as $flags) {
        $msg = $request;
        Assert::same($server->recvmsg($msg, $flags, 2), 2);
        Assert::same($msg['iov'], ['ok']);
    }
    foreach ([['buffer_size' => -1], ['controllen' => 65537]] as $invalid) {
        $msg = $invalid;
        Assert::false(@$server->recvmsg($msg));
        Assert::same($msg, $invalid);
    }
    $tcp = new Socket(AF_INET, SOCK_STREAM);
    Assert::false($tcp->recvmsg($msg));
    Assert::greaterThan($tcp->errCode, 0);
});
echo "OK\n";
?>
--EXPECT--
OK
