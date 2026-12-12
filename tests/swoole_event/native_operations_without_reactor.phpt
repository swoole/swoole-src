--TEST--
swoole_event: operations without a reactor and zero-argument validation remain safe
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/api/event_tcp_pair.php';

use Swoole\Event;
use SwooleTest\Assert;
use function SwooleTest\event_tcp_pair;

[$reader, $writer] = event_tcp_pair();
Assert::false(Event::isset($reader));
Assert::false(Event::dispatch());
Assert::null(Event::wait());
Assert::null(Event::rshutdown());
Assert::null(Event::exit());

$warnings = [];
set_error_handler(static function ($severity, $message) use (&$warnings) {
    Assert::same($severity, E_WARNING);
    $warnings[] = $message;
    return true;
});
try {
    Assert::false(Event::set($reader));
    Assert::false(Event::write($reader, 'data'));
} finally {
    restore_error_handler();
}
Assert::count($warnings, 2);

// Argument parsing must still run when no reactor exists.
foreach (['exit', 'wait', 'rshutdown', 'dispatch'] as $method) {
    $caught = false;
    try {
        Event::$method(1);
    } catch (ArgumentCountError $error) {
        $caught = true;
    }
    Assert::true($caught, $method . ' must reject unexpected arguments');
}
$caught = false;
try {
    Event::isset();
} catch (ArgumentCountError $error) {
    $caught = true;
}
Assert::true($caught);

// del() may initialize an empty reactor, but cannot find an unregistered fd.
Assert::false(Event::del($reader));
Assert::false(Event::isset($reader));
Event::wait();
Event::wait();

// Lazy initialization still works after the empty reactor has been destroyed.
$called = 0;
Assert::true(Event::defer(static function () use (&$called) {
    $called++;
}));
Assert::true(Event::dispatch());
Assert::same($called, 1);
Event::wait();
Assert::false(Event::dispatch());

foreach ([false, true] as $before) {
    Assert::true(Event::cycle(static function () {}, $before));
    Assert::true(Event::cycle(null, $before));
    Assert::false(Event::cycle(null, $before));
    Event::wait();
}

fclose($reader);
fclose($writer);
echo "DONE\n";
?>
--EXPECT--
DONE
