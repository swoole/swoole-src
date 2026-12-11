--TEST--
swoole_event: native explicit and automatic rshutdown drain pending deferred callbacks
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Event;
use SwooleTest\Assert;

// Linux deprecates waiting during shutdown; Windows retains the automatic wait path.
error_reporting(E_ALL & ~E_DEPRECATED);
$ran = false;
Assert::true(Event::defer(static function () use (&$ran) {
    $ran = true;
}));
Event::rshutdown();
Assert::true($ran);
Assert::false(Event::dispatch());
echo "EXPLICIT\n";
Assert::true(Event::defer(static function () {
    echo "AUTOMATIC\n";
}));
// Deliberately omit wait(): the registered shutdown function must drain this loop.
?>
--EXPECT--
EXPLICIT
AUTOMATIC
