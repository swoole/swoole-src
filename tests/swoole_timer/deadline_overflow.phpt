--TEST--
swoole_timer: overflowing deadlines are rejected without affecting existing timers
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip('64-bit integers are required', PHP_INT_SIZE < 8);
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Swoole\Coroutine::set(['log_file' => DEV_NULL]);
$called = 0;
// A fired timer guarantees a positive relative clock even when coroutine sleep uses io_uring.
Swoole\Timer::after(1, static function () use (&$called) {
    $id = Swoole\Timer::after(10, static function () use (&$called) { $called++; });
    $before = Swoole\Timer::info($id);
    $count = Swoole\Timer::stats()['num'];
    Assert::false(@Swoole\Timer::after(PHP_INT_MAX, static function () { Assert::true(false); }));
    Assert::false(@Swoole\Timer::tick(PHP_INT_MAX, static function () { Assert::true(false); }));
    Assert::same(Swoole\Timer::stats()['num'], $count);
    Assert::same(Swoole\Timer::info($id), $before);
});
Swoole\Event::wait();
Assert::same($called, 1);
echo "DONE\n";
?>
--EXPECT--
DONE
