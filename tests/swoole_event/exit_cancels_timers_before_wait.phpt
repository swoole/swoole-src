--TEST--
swoole_event: exit cancels after and tick timers before wait and permits a new timer
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Event;
use Swoole\Timer;
use SwooleTest\Assert;

Assert::null(Event::exit());
$called = 0;
$callback = static function ($id = null) use (&$called) {
    $called++;
    // A broken cancellation must fail the test without leaving an endless tick.
    if ($id !== null) {
        Timer::clear($id);
    }
};
$reference = WeakReference::create($callback);
$after = Timer::after(1, $callback);
$tick = Timer::tick(1, $callback);
unset($callback);
Assert::true(Timer::exists($after));
Assert::true(Timer::exists($tick));
Assert::notNull($reference->get());

Event::exit();
Assert::false(Timer::exists($after));
Assert::false(Timer::exists($tick));
Assert::null($reference->get(), 'cancelled timers must release their callback');
Assert::null(Event::exit());
Event::wait();
Assert::same($called, 0);

// Cancelling one loop's timers must not prevent the next loop from running.
$fired = false;
Timer::after(1, static function () use (&$fired) {
    $fired = true;
});
Event::wait();
Assert::true($fired);
echo "DONE\n";
?>
--EXPECT--
DONE
