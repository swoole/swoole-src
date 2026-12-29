--TEST--
swoole_thread: a timed lock succeeds when released during the last polling interval
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_nts();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Thread;
use Swoole\Thread\Barrier;
use Swoole\Thread\Lock;

$args = Thread::getArguments();
if ($args !== null) {
    [$lock, $barrier] = $args;
    $barrier->wait();
    if (Assert::true($lock->lock(LOCK_EX, 0.4))) {
        Assert::true($lock->unlock());
    }
    return;
}

$lock = new Lock(defined(Lock::class . '::SPINLOCK') ? Lock::SPINLOCK : Lock::MUTEX);
$barrier = new Barrier(2);
Assert::true($lock->lock());
$thread = new Thread(__FILE__, $lock, $barrier);
$barrier->wait();
// The old exponential backoff made its last attempt at about 255 ms.
usleep(320000);
Assert::true($lock->unlock());
$thread->join();
echo "DONE\n";
?>
--EXPECT--
DONE
