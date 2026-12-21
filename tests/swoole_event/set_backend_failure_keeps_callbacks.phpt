--TEST--
swoole_event: epoll update failure preserves old callbacks and releases both candidates
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_linux();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Event;

Assert::setThrowException(true);
swoole_async_set(['enable_coroutine' => false]);
Co::set(['log_level' => SWOOLE_LOG_NONE]);
[$reader, $writer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
$oldRead = static function () {};
$oldWrite = static function () {};
$readReference = WeakReference::create($oldRead);
$writeReference = WeakReference::create($oldWrite);
$fd = Event::add($reader, $oldRead, $oldWrite, SWOOLE_EVENT_READ);
Assert::integer($fd);
unset($oldRead, $oldWrite);

// Keep the Event registration but close its external descriptor to force EPOLL_CTL_MOD to fail.
fclose($reader);
$newRead = static function () {};
$newWrite = static function () {};
$newReadReference = WeakReference::create($newRead);
$newWriteReference = WeakReference::create($newWrite);
try {
    Assert::false(@Event::set($fd, $newRead, $newWrite, SWOOLE_EVENT_READ | SWOOLE_EVENT_WRITE));
    unset($newRead, $newWrite);
    Assert::null($newReadReference->get());
    Assert::null($newWriteReference->get());
    Assert::true(Event::isset($fd, SWOOLE_EVENT_READ));
    Assert::false(Event::isset($fd, SWOOLE_EVENT_WRITE));
    Event::defer(static function () use ($fd, $readReference, $writeReference) {
        // A failed update must not have scheduled the old callbacks for deferred release.
        Assert::notNull($readReference->get());
        Assert::notNull($writeReference->get());
        Assert::true(Event::del($fd));
    });
    Event::wait();
    Assert::null($readReference->get());
    Assert::null($writeReference->get());
} finally {
    @Event::del($fd);
    Event::wait();
    fclose($writer);
}
echo "DONE\n";
?>
--EXPECT--
DONE
