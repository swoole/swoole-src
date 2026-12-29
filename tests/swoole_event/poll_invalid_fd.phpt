--TEST--
swoole_event: poll releases a closed descriptor without reporting it as readable
--SKIPIF--
<?php
if (!defined('SOCKET_EBADF')) {
    exit('skip requires sockets');
}
ob_start();
(new ReflectionExtension('swoole'))->info();
if (strpos(ob_get_clean(), 'epoll') !== false || PHP_OS_FAMILY === 'Windows') {
    exit('skip requires the poll reactor');
}
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\System;
use Swoole\Event;
use SwooleTest\Assert;

swoole_async_set(['enable_kqueue' => false]);
[$reader, $writer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
$callback = static function () {
    echo "unexpected read\n";
};
$reference = WeakReference::create($callback);
$fd = Event::add($reader, $callback);
Assert::integer($fd);
unset($callback);
fclose($reader);

// Bound the wait even if the backend never reports the closed descriptor.
Event::defer(static function () {});
Assert::true(Event::dispatch());
Assert::false(Event::isset($fd));
Assert::null($reference->get());
Event::wait();
fclose($writer);

Coroutine::set(['hook_flags' => 0]);
Coroutine\run(function () {
    [$reader, $writer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
    Event::defer(static function () use ($reader) {
        fclose($reader);
    });
    Assert::false(System::waitEvent($reader, SWOOLE_EVENT_READ, 1));
    Assert::same(swoole_last_error(), SOCKET_EBADF);
    fclose($writer);
});
echo "DONE\n";
?>
--EXPECT--
DONE
