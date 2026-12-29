--TEST--
swoole_event: user handlers are installed on a reactor already created by a timer
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/api/event_tcp_pair.php';

use Swoole\Event;
use Swoole\Timer;
use SwooleTest\Assert;
use function SwooleTest\event_tcp_pair;

[$reader, $writer] = event_tcp_pair();
for ($round = 0; $round < 2; $round++) {
    $timer = Timer::after(1000, static function () {
        Assert::true(false, 'the initialization timer must be cancelled');
    });
    Assert::true(Timer::clear($timer));

    $received = '';
    $writes = 0;
    $watchdog = Timer::after(2000, static function () {
        Assert::true(false, 'user handlers did not finish the local exchange');
        Event::exit();
    });
    Assert::notSame(Event::add($reader, static function ($stream) use (&$received, $watchdog) {
        $received .= fread($stream, 8192);
        if (strlen($received) === strlen('beforeduring')) {
            Assert::true(Event::del($stream));
            Assert::true(Timer::clear($watchdog));
        }
    }), false);
    Assert::notSame(Event::add($writer, null, static function ($stream) use (&$writes) {
        $writes++;
        Assert::true(Event::write($stream, 'during'));
        Assert::true(Event::del($stream));
    }, SWOOLE_EVENT_WRITE), false);

    // These operations are valid before the first wait(), while running is still false.
    Assert::true(Event::set($reader, null, null, SWOOLE_EVENT_READ));
    Assert::true(Event::isset($reader, SWOOLE_EVENT_READ));
    Assert::false(Event::isset($reader, SWOOLE_EVENT_WRITE));
    Assert::true(Event::isset($writer, SWOOLE_EVENT_WRITE));
    Assert::true(Event::write($writer, 'before'));
    Event::wait();

    Assert::same($received, 'beforeduring');
    Assert::same($writes, 1);
    Assert::false(Event::isset($reader));
    Assert::false(Event::isset($writer));
}

fclose($reader);
fclose($writer);
echo "DONE\n";
?>
--EXPECT--
DONE
