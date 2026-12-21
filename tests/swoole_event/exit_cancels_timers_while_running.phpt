--TEST--
swoole_event: exit from a running callback cancels all pending user timers
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Event;
use Swoole\Timer;
use SwooleTest\Assert;

$unexpected = 0;
$callback = static function () use (&$unexpected) {
    $unexpected++;
};
$reference = WeakReference::create($callback);
$after = Timer::after(1000, $callback);
$tick = Timer::tick(1000, $callback);
unset($callback);

$exited = false;
Event::defer(static function () use ($after, $tick, &$exited) {
    Assert::true(Timer::exists($after));
    Assert::true(Timer::exists($tick));
    Event::exit();
    Assert::false(Timer::exists($after));
    Assert::false(Timer::exists($tick));
    $exited = true;
});
Event::wait();
Assert::true($exited);
Assert::same($unexpected, 0);
Assert::null($reference->get());
echo "DONE\n";
?>
--EXPECT--
DONE
