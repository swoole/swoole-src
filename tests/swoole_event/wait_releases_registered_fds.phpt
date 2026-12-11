--TEST--
swoole_event: descriptors and cycle callbacks left on a finished event loop are released
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Event;

[$a, $b] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);

$read = function () {};
$cycle = function () {};
$readRef = WeakReference::create($read);
$cycleRef = WeakReference::create($cycle);
Assert::notSame(Event::add($a, $read), false);
Assert::true(Event::cycle($cycle));
unset($read, $cycle);

// Leave the loop without Event::del(); the reactor is freed when wait() returns.
Event::defer(function () {
    Event::exit();
});
Event::wait();

Assert::null($readRef->get(), 'read callback must be released with the event loop');
Assert::null($cycleRef->get(), 'cycle callback must be released with the event loop');

// A cycle callback cleared right before the loop ends is released as well.
$cycle = function () {};
$cycleRef = WeakReference::create($cycle);
Assert::true(Event::cycle($cycle));
unset($cycle);
Event::defer(function () {
    Event::cycle(null);
    Event::exit();
});
Event::wait();
Assert::null($cycleRef->get(), 'cleared cycle callback must be released with the event loop');

// So are a replaced cycle callback and its replacement.
$old = function () {};
$new = function () {};
$oldRef = WeakReference::create($old);
$newRef = WeakReference::create($new);
Assert::true(Event::cycle($old));
unset($old);
Event::defer(function () use (&$new) {
    Event::cycle($new);
    $new = null;
    Event::exit();
});
Event::wait();
Assert::null($oldRef->get(), 'replaced cycle callback must be released with the event loop');
Assert::null($newRef->get(), 'replacement cycle callback must be released with the event loop');

// The same descriptor can be registered with the next event loop.
Assert::notSame(Event::add($a, function () {}), false);
Assert::true(Event::isset($a));
Assert::true(Event::del($a));
Event::wait();
echo "DONE\n";
?>
--EXPECT--
DONE
