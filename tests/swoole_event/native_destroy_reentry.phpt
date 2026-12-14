--TEST--
swoole_event: reactor destruction rejects reentrant Event operations and releases both callbacks
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/api/event_tcp_pair.php';

use Swoole\Event;
use SwooleTest\Assert;
use function SwooleTest\event_tcp_pair;

class DestroyReentryHandler
{
    public static int $destroyed = 0;

    public function __construct(private array $streams)
    {
    }

    public function __invoke($stream): void
    {
        Assert::true(false, 'registered callbacks must not run');
    }

    public function __destruct()
    {
        self::$destroyed++;
        $callback = static function () {
            Assert::true(false, 'reentrant callbacks must not run');
        };
        $reference = WeakReference::create($callback);
        set_error_handler(static function ($severity, $message) {
            // set/del report an unavailable reactor; write reports the emptied fd table.
            Assert::same($severity, E_WARNING);
            return true;
        });
        try {
            foreach ($this->streams as $stream) {
                Assert::false(Event::isset($stream));
                Assert::false(Event::add($stream, $callback));
                Assert::false(Event::set($stream, $callback));
                Assert::false(Event::del($stream));
                Assert::false(Event::write($stream, 'unexpected'));
            }
            Assert::false(Event::defer($callback));
            Assert::false(Event::cycle($callback));
            Assert::false(Event::cycle($callback, true));
            Assert::false(Event::cycle(null));
            Assert::false(Event::dispatch());
            Assert::null(Event::wait());
            Assert::null(Event::rshutdown());
            Assert::null(Event::exit());
        } finally {
            restore_error_handler();
        }
        unset($callback);
        Assert::null($reference->get(), 'rejected operations must not retain the callback');
    }
}

[$reader, $writer] = event_tcp_pair();
$references = [];
foreach ([$reader, $writer] as $stream) {
    $read = new DestroyReentryHandler([$reader, $writer]);
    $write = new DestroyReentryHandler([$reader, $writer]);
    $references[] = WeakReference::create($read);
    $references[] = WeakReference::create($write);
    // Store both callbacks, but only request READ so neither is ready before exit.
    Assert::notSame(Event::add($stream, $read, $write, SWOOLE_EVENT_READ), false);
    unset($read, $write);
}
Event::defer(static function () {
    Event::exit();
});
Event::wait();
Assert::same(DestroyReentryHandler::$destroyed, 4);
foreach ($references as $reference) {
    Assert::null($reference->get());
}

// The wrappers did not close the user-owned streams, and no stale fd entry remains.
Assert::same(fwrite($writer, 'alive'), 5);
stream_set_blocking($reader, true);
stream_set_timeout($reader, 2);
Assert::same(fread($reader, 5), 'alive');
stream_set_blocking($reader, false);
Assert::notSame(Event::add($reader, static function () {}), false);
Assert::true(Event::del($reader));
Event::wait();
fclose($reader);
fclose($writer);
echo "DONE\n";
?>
--EXPECT--
DONE
