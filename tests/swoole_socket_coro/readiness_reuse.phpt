--TEST--
swoole_socket_coro: repeated reads release the descriptor for other watchers and reactor exit
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\System;
use Swoole\Event;
use SwooleTest\Assert;

Assert::setThrowException(true);
$keep = [];
Coroutine\run(function () use (&$keep) {
    [$reader, $writer] = $keep = swoole_coroutine_socketpair(AF_UNIX, SOCK_STREAM, 0);
    foreach (['a', 'b'] as $byte) {
        Event::defer(fn () => Assert::same($writer->send($byte), 1));
        Assert::same($reader->recv(1, 1), $byte);
    }
    // A different watcher can borrow the fd while the read callback is still on the stack.
    Event::defer(fn () => Assert::same($writer->send('cd'), 2));
    Assert::same(System::waitEvent($reader->fd, SWOOLE_EVENT_READ, 1), SWOOLE_EVENT_READ);
    Assert::same($reader->recv(1, 1), 'c');
    Coroutine::sleep(0.01);
    Assert::same($reader->recv(1, 1), 'd');
    Event::defer(fn () => Assert::same($writer->send('e'), 1));
    Assert::same($reader->recv(1, 1), 'e');
    // Neither end is closed. An idle read registration would prevent the loop from exiting.
});
echo "DONE\n";
?>
--EXPECT--
DONE
