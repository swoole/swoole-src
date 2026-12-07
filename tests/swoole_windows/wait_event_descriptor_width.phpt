--TEST--
swoole_windows: waitEvent keeps all bits of a native socket descriptor
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
skip('64-bit Windows only', PHP_OS_FAMILY !== 'Windows' || PHP_INT_SIZE !== 8);
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/wait_event_test.php';

use Swoole\Coroutine;
use Swoole\Coroutine\System;

Coroutine\run(function () {
    $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    $client = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($client->connect('127.0.0.1', $listener->getsockname()['port']));
    $peer = $listener->accept();
    Assert::same(System::waitEvent($client, SWOOLE_EVENT_WRITE, 0), SWOOLE_EVENT_WRITE);
    foreach ([0x1FFFFFFFF, 0x100FFFFFFFF] as $invalid) {
        foreach ([0, 0.01] as $timeout) {
            // These positive values must reach Winsock, rather than becoming signed -1 in PHP's FD conversion.
            Assert::false(System::waitEvent($invalid, SWOOLE_EVENT_WRITE, $timeout));
            wait_event_test_error('EBADF', 'ENOTSOCK');
        }
    }
    Assert::same($client->send('x'), 1);
    Assert::same($peer->recv(1), 'x');
});
echo "DONE\n";
?>
--EXPECT--
DONE
