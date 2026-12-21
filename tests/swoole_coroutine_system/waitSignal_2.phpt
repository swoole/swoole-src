--TEST--
swoole_coroutine_system: waitSignal 2
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Atomic;
use Swoole\Coroutine;
use Swoole\Coroutine\System;
use Swoole\Process;

$atomic = new Atomic;

$pid = getmypid();
$killer = new Process(function () use ($pid, $atomic) {
    $atomic->wait();
    echo "2\n";
    Process::kill($pid, SIGUSR1);
    $atomic->wait();
    echo "6\n";
    echo "8\n";
    Process::kill($pid, SIGUSR2);
});
$killer->start();

Coroutine\run(function () use ($atomic) {
    echo "1\n";
    // Notify the sender only after waitSignal() has registered the listener and yielded.
    Swoole\Event::defer(fn () => $atomic->wakeup());
    $list = [SIGUSR1, SIGUSR2, SIGIO];
    Assert::eq(System::waitSignal($list), SIGUSR1);
    echo "3\n";
    Assert::false(System::waitSignal($list, 0.01));
    echo "4\n";
    echo "5\n";
    Swoole\Event::defer(fn () => $atomic->wakeup());
    Assert::eq(System::waitSignal($list), SIGUSR2);
    echo "7\n";
    System::wait();
    echo "9\n";
});

?>
--EXPECT--
1
2
3
4
5
6
8
7
9
