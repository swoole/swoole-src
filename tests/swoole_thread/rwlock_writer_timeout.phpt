--TEST--
swoole_thread: Windows RWLock wakes readers when the last waiting writer times out
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_win();
skip_if_nts();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Thread;
use Swoole\Thread\Lock;

$args = Thread::getArguments();
if ($args !== null) {
    [$lock] = $args;
    Assert::false($lock->lock(LOCK_EX, 0.5));
    return;
}

$lock = new Lock(Lock::RWLOCK);
Assert::true($lock->lock(LOCK_SH));
$writer = new Thread(__FILE__, $lock);

// A shared probe fails only once the writer is queued behind our read lock.
$deadline = microtime(true) + 5;
while ($lock->lock(LOCK_SH | LOCK_NB)) {
    $lock->unlock();
    Assert::lessThan(microtime(true), $deadline);
    usleep(1000);
}

Assert::true($lock->lock(LOCK_SH, 2.0));
Assert::true($lock->unlock());
Assert::true($lock->unlock());
$writer->join();
echo "DONE\n";
?>
--EXPECT--
DONE
