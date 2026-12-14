--TEST--
swoole_event: both cycle slots reject destructor reentry without any registered fd
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Event;
use SwooleTest\Assert;

class CycleDestroyReentryHandler
{
    public static int $destroyed = 0;

    public function __invoke(): void
    {
    }

    public function __destruct()
    {
        self::$destroyed++;
        Assert::false(Event::cycle(static function () {}));
        Assert::false(Event::cycle(static function () {}, true));
        Assert::false(Event::cycle(null));
        Assert::false(Event::cycle(null, true));
        Assert::false(Event::defer(static function () {}));
        Assert::false(Event::dispatch());
        Assert::null(Event::wait());
        Assert::null(Event::rshutdown());
        Assert::null(Event::exit());
    }
}

$references = [];
foreach ([false, true] as $before) {
    $handler = new CycleDestroyReentryHandler();
    $references[] = WeakReference::create($handler);
    Assert::true(Event::cycle($handler, $before));
    unset($handler);
}
Event::defer(static function () {
    Event::exit();
});
Event::wait();
Assert::same(CycleDestroyReentryHandler::$destroyed, 2);
foreach ($references as $reference) {
    Assert::null($reference->get());
}

// A fresh reactor can install and clear either slot after the old one is gone.
foreach ([false, true] as $before) {
    Assert::true(Event::cycle(static function () {}, $before));
    Assert::true(Event::cycle(null, $before));
}
Event::wait();
echo "DONE\n";
?>
--EXPECT--
DONE
