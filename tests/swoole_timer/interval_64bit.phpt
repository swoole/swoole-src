--TEST--
swoole_timer: after and tick preserve millisecond intervals beyond 32 bits
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip('64-bit integers are required', PHP_INT_SIZE < 8);
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Timer;

Assert::same(SWOOLE_TIMER_MAX_MS, PHP_INT_MAX);
$unexpected = static function () {
    Assert::true(false);
};
$ids = [];
foreach ([2147483648, 4294967297] as $ms) {
    $once = Timer::after($ms, $unexpected);
    $tick = Timer::tick($ms, $unexpected);
    Assert::greaterThanEq(Timer::info($once)['exec_msec'], $ms);
    Assert::same(Timer::info($tick)['interval'], $ms);
    $ids[] = $once;
    $ids[] = $tick;
}

// A short timer must still run while the long timers remain pending.
Timer::after(10, static function () use ($ids) {
    foreach ($ids as $id) {
        Assert::true(Timer::clear($id));
    }
    echo "DONE\n";
});
Swoole\Event::wait();
?>
--EXPECT--
DONE
