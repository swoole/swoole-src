--TEST--
swoole_thread: contended mutex handoff does not lose the next owner's unlock
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_nts();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Thread;
use Swoole\Thread\Atomic;
use Swoole\Thread\Lock;

$args = Thread::getArguments();
if ($args === null) {
    $lock = new Lock();
    $ready = new Atomic(0);
    $count = new Atomic(0);
    $failed = new Atomic(0);
    $threads = [];
    for ($i = 0; $i < 2; ++$i) {
        $threads[] = new Thread(__FILE__, $lock, $ready, $count, $failed);
    }
    foreach ($threads as $thread) {
        $thread->join();
    }
    Assert::same($failed->get(), 0);
    Assert::same($count->get(), 10000);
    Assert::true($lock->lock(LOCK_EX | LOCK_NB));
    Assert::true($lock->unlock());
    echo "DONE\n";
} else {
    [$lock, $ready, $count, $failed] = $args;
    $ready->add();
    $deadline = microtime(true) + 10;
    while ($ready->get() !== 2) {
        if (microtime(true) >= $deadline) {
            $failed->add();
            return;
        }
        usleep(100);
    }
    for ($i = 0; $i < 5000; ++$i) {
        while (!$lock->lock(LOCK_EX | LOCK_NB)) {
            if (microtime(true) >= $deadline) {
                $failed->add();
                return;
            }
        }
        $count->add();
        $lock->unlock();
    }
}
?>
--EXPECT--
DONE
