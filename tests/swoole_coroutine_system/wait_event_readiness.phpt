--TEST--
swoole_coroutine_system: waitEvent readiness, timeout validation and borrowed socket ownership
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/wait_event_test.php';

use Swoole\Coroutine;
use Swoole\Coroutine\System;

Coroutine::set(['hook_flags' => 0]);
[$client, $peer] = wait_event_test_pair();
Assert::same(System::waitEvent($client, SWOOLE_EVENT_WRITE, 0), SWOOLE_EVENT_WRITE);
Assert::same(System::waitEvent($client, SWOOLE_EVENT_WRITE, 1), SWOOLE_EVENT_WRITE);
// An unavailable descriptor cannot suspend a caller that has no coroutine/reactor.
Assert::false(System::waitEvent($client, SWOOLE_EVENT_READ, 0.01));
Assert::same(swoole_last_error(), SOCKET_EINVAL);

Coroutine\run(function () use ($client, $peer) {
    Assert::false(System::waitEvent($client, 0, 1));
    Assert::same(swoole_last_error(), SOCKET_EINVAL);
    foreach ([NAN, INF, -INF, PHP_FLOAT_MAX] as $timeout) {
        Assert::false(System::waitEvent($client, SWOOLE_EVENT_READ, $timeout));
        Assert::same(swoole_last_error(), SOCKET_EINVAL);
    }
    Assert::false(System::waitEvent($client, SWOOLE_EVENT_READ, 0));
    Assert::same(swoole_last_error(), SOCKET_ETIMEDOUT);
    Assert::false(System::waitEvent($client, SWOOLE_EVENT_READ, 0.005));
    Assert::same(swoole_last_error(), SOCKET_ETIMEDOUT);

    Swoole\Timer::after(5, function () use ($peer) {
        Assert::same(fwrite($peer, 'x'), 1);
    });
    Assert::same(System::waitEvent($client, SWOOLE_EVENT_READ, 1), SWOOLE_EVENT_READ);
    foreach ([0, 1, -1] as $timeout) {
        Assert::same(
            System::waitEvent($client, SWOOLE_EVENT_READ | SWOOLE_EVENT_WRITE, $timeout),
            SWOOLE_EVENT_READ | SWOOLE_EVENT_WRITE
        );
        Assert::same(System::waitEvent($client, SWOOLE_EVENT_READ, $timeout), SWOOLE_EVENT_READ);
    }
    Assert::same(fread($client, 1), 'x');
    Assert::same(fwrite($client, 'y'), 1);
    Assert::same(System::waitEvent($peer, SWOOLE_EVENT_READ, 1), SWOOLE_EVENT_READ);
    Assert::same(fread($peer, 1), 'y');

    // Buffered input and EOF remain readable after the peer closes.
    Assert::same(fwrite($peer, 'z'), 1);
    fclose($peer);
    Assert::same(System::waitEvent($client, SWOOLE_EVENT_READ, 1), SWOOLE_EVENT_READ);
    Assert::same(System::waitEvent($client, SWOOLE_EVENT_READ, 0), SWOOLE_EVENT_READ);
    Assert::same(fread($client, 1), 'z');
    Assert::same(System::waitEvent($client, SWOOLE_EVENT_READ, 1), SWOOLE_EVENT_READ);
    Assert::same(fread($client, 1), '');
    Assert::true(fclose($client));

    $socket = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
    $fd = $socket->fd;
    $socket->close();
    foreach ([0, 1] as $timeout) {
        Assert::false(System::waitEvent($fd, SWOOLE_EVENT_WRITE, $timeout));
        Assert::oneOf(swoole_last_error(), [SOCKET_EBADF, SOCKET_ENOTSOCK]);
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
