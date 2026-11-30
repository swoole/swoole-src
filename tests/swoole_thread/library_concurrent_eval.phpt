--TEST--
swoole_thread: library startup preserves eval and function execution in running interpreters
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_nts();
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Thread;
use Swoole\Thread\Queue;
use SwooleTest\Assert;

$args = Thread::getArguments();
if ($args !== null) {
    Assert::true(function_exists('Swoole\Coroutine\run'));
    Assert::true(class_exists('Swoole\Coroutine\WaitGroup'));
    $call = eval('return static fn (int $value): int => $value + 1;');
    Assert::same($call(41), 42);
    Assert::same($args[0]->pop(5), 'stop');
    return;
}

for ($round = 0; $round < 3; ++$round) {
    $release = new Queue();
    $threads = [];
    for ($i = 0; $i < 8; ++$i) {
        $threads[] = new Thread(__FILE__, $release);
        // A new interpreter can still be in RINIT while this interpreter executes ordinary PHP.
        // Under TSan this also detects loader locks that protect writers but exclude these readers.
        for ($value = 0; $value < 64; ++$value) {
            $call = eval('return static fn (int $value): int => $value + 1;');
            Assert::same($call($value), $value + 1);
        }
    }
    foreach ($threads as $thread) {
        $release->push('stop', Queue::NOTIFY_ONE);
    }
    foreach ($threads as $thread) {
        Assert::true($thread->join());
        Assert::same($thread->getExitStatus(), 0);
    }
    Assert::same(Thread::activeCount(), 1);
}
echo "DONE\n";
?>
--EXPECT--
DONE
