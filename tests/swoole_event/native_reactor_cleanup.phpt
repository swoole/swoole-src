--TEST--
swoole_event: native TCP descriptors and cycle callbacks left on a finished event loop are released
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/api/event_tcp_pair.php';

use Swoole\Event;
use SwooleTest\Assert;
use function SwooleTest\event_tcp_pair;

[$a, $b] = event_tcp_pair();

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

// The next defer queue is discarded if set() and exit() run in the same deferred callback.
$read = static function () {};
$write = static function () {};
$readRef = WeakReference::create($read);
$writeRef = WeakReference::create($write);
Assert::notSame(Event::add($a, $read, $write, SWOOLE_EVENT_READ), false);
unset($read, $write);
Event::defer(static function () use ($a, $readRef, $writeRef) {
    $replacement = static function () {};
    Assert::true(Event::set($a, $replacement, $replacement, SWOOLE_EVENT_READ));
    Assert::notNull($readRef->get());
    Assert::notNull($writeRef->get());
    Event::exit();
});
Event::wait();
Assert::null($readRef->get(), 'replaced read callback was retained after exit');
Assert::null($writeRef->get(), 'replaced write callback was retained after exit');

// The same descriptor can be registered with the next event loop.
Assert::notSame(Event::add($a, function () {}), false);
Assert::true(Event::isset($a));
Assert::true(Event::del($a));
Event::wait();
// A callback destructor may inspect every registration while the reactor is being freed.
$destructed = 0;
foreach ([$a, $b] as $stream) {
    Event::add($stream, new class([$a, $b], $destructed) {
        public function __construct(private array $streams, private int &$destructed) {}
        public function __invoke($stream): void {}
        public function __destruct()
        {
            $this->destructed++;
            foreach ($this->streams as $stream) {
                Assert::false(Event::isset($stream));
            }
        }
    });
}
Event::defer(static function () { Event::exit(); });
Event::wait();
Assert::same($destructed, 2);
fclose($a);
fclose($b);
echo "DONE\n";
?>
--EXPECT--
DONE
