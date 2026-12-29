--TEST--
swoole_event: native TCP successful updates preserve null callbacks and defer replaced callback release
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
[$reader, $writer] = event_tcp_pair();
$seen = [];
$oldRead = static function () { Assert::true(false, 'Old read callback must be replaced'); };
$oldWrite = static function () { Assert::true(false, 'Old write callback must be replaced'); };
$oldReadReference = WeakReference::create($oldRead);
$oldWriteReference = WeakReference::create($oldWrite);
Assert::integer(Event::add($reader, $oldRead, $oldWrite, SWOOLE_EVENT_READ));
unset($oldRead, $oldWrite);

$newWrite = static function ($stream) use (&$seen) {
    $seen[] = 'write';
    Assert::true(Event::del($stream));
};
$newWriteReference = WeakReference::create($newWrite);
$newRead = static function ($stream) use (&$seen, $newWrite) {
    $seen[] = 'read';
    Assert::same(fread($stream, 1), 'x');
    // Replace a callback from inside another callback; null keeps the current read callback.
    Assert::true(Event::set($stream, null, $newWrite, SWOOLE_EVENT_WRITE));
};
$newReadReference = WeakReference::create($newRead);
try {
    Assert::true(Event::set($reader, $newRead, null, SWOOLE_EVENT_READ));
    unset($newRead, $newWrite);
    Assert::notNull($oldReadReference->get());
    Assert::notNull($oldWriteReference->get());
    Assert::notNull($newReadReference->get());
    Assert::same(fwrite($writer, 'x'), 1);
    Event::wait();
    Assert::same($seen, ['read', 'write']);
    Assert::null($oldReadReference->get());
    Assert::null($oldWriteReference->get());
    Assert::null($newReadReference->get());
    Assert::null($newWriteReference->get());
} finally {
    @Event::del($reader);
    Event::wait();
    fclose($reader);
    fclose($writer);
}
echo "DONE\n";
?>
--EXPECT--
DONE
