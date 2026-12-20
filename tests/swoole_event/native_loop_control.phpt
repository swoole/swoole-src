--TEST--
swoole_event: native defer, single-iteration dispatch and before/after cycle callbacks
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Event;
use SwooleTest\Assert;

Assert::false(Event::dispatch());
$deferred = [];
Assert::true(Event::defer(static function () use (&$deferred) {
    $deferred[] = 'first';
    Assert::true(Event::defer(static function () use (&$deferred) {
        $deferred[] = 'second';
    }));
}));
Assert::true(Event::dispatch());
Assert::same($deferred, ['first']);
Assert::true(Event::dispatch());
Assert::same($deferred, ['first', 'second']);
Event::wait();
Assert::false(Event::dispatch());

$seen = [];
Assert::false(Event::cycle(null, true));
Assert::false(Event::cycle(null));
Assert::true(Event::cycle(static function () use (&$seen) {
    $seen[] = 'before';
    Assert::true(Event::cycle(null, true));
}, true));
Assert::true(Event::cycle(static function () use (&$seen) {
    $seen[] = 'after';
    Assert::true(Event::cycle(null));
}));
Assert::true(Event::defer(static function () use (&$seen) {
    $seen[] = 'defer';
}));
Event::wait();
Assert::same($seen, ['before', 'defer', 'after']);
Assert::false(Event::dispatch());
echo "DONE\n";
?>
--EXPECT--
DONE
