--TEST--
swoole_event: native TCP failed callback updates preserve the previous callbacks and event mask
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/api/event_tcp_pair.php';

use Swoole\Event;
use SwooleTest\Assert;
use function SwooleTest\event_tcp_pair;

Assert::setThrowException(true);
swoole_async_set(['enable_coroutine' => false]);

function checkFailedUpdate(bool $read, bool $invalidCallable): void
{
    [$reader, $writer] = event_tcp_pair();
    $seen = [];
    $old = static function ($stream) use (&$seen, $read) {
        $seen[] = 'old';
        if ($read) {
            Assert::same(fread($stream, 1), 'x');
        }
        Assert::true(Event::del($stream));
    };
    $oldReference = WeakReference::create($old);
    $events = $read ? SWOOLE_EVENT_READ : SWOOLE_EVENT_WRITE;
    Assert::integer(Event::add($reader, $read ? $old : null, $read ? null : $old, $events));
    unset($old);

    $candidate = static function () { Assert::true(false, 'Failed update installed a new callback'); };
    $candidateReference = WeakReference::create($candidate);
    try {
        $missing = $invalidCallable ? 'swoole_event_missing_callback' : null;
        try {
            $result = @Event::set($reader, $read ? $candidate : $missing, $read ? $missing : $candidate,
                SWOOLE_EVENT_READ | SWOOLE_EVENT_WRITE);
            Assert::false($invalidCallable, 'An invalid callable must throw');
            Assert::false($result);
        } catch (Swoole\Exception $exception) {
            Assert::true($invalidCallable);
            Assert::contains($exception->getMessage(), $read ? 'writable_callback' : 'readable_callback');
            // Exception traces retain call arguments, including the candidate closure.
            unset($exception);
        }
        unset($candidate);
        Assert::null($candidateReference->get());
        Assert::notNull($oldReference->get());
        Assert::same(Event::isset($reader, SWOOLE_EVENT_READ), $read);
        Assert::same(Event::isset($reader, SWOOLE_EVENT_WRITE), !$read);
        if ($read) {
            Assert::same(fwrite($writer, 'x'), 1);
        }
        Event::wait();
        Assert::same($seen, ['old']);
        Assert::null($oldReference->get());
    } finally {
        @Event::del($reader);
        Event::wait();
        fclose($reader);
        fclose($writer);
    }
}

foreach ([true, false] as $read) {
    checkFailedUpdate($read, false);
    checkFailedUpdate($read, true);
}
echo "DONE\n";
?>
--EXPECT--
DONE
