--TEST--
swoole_event: successful updates preserve null callbacks and defer replaced callback release
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Event;

Assert::setThrowException(true);
swoole_async_set(['enable_coroutine' => false]);
[$reader, $writer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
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
