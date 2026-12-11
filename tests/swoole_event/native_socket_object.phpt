--TEST--
swoole_event: native ext/sockets objects and integer descriptors refer to the same registration
--SKIPIF--
<?php
if (!extension_loaded('swoole')) die('skip swoole required');
if (!extension_loaded('sockets')) die('skip sockets required');
if (!property_exists(Swoole\Coroutine\Socket::class, '__ext_sockets_nonblock')) die('skip Swoole sockets support required');
?>
--FILE--
<?php
require __DIR__ . '/../include/api/event_tcp_pair.php';

use Swoole\Event;
use SwooleTest\Assert;
use function SwooleTest\event_tcp_pair;

[$reader, $writer] = event_tcp_pair();
$socket = socket_import_stream($reader);
Assert::isInstanceOf($socket, Socket::class);
$received = '';
$fd = Event::add($socket, static function ($argument) use ($socket, &$received) {
    Assert::same($argument, $socket);
    $received .= socket_read($argument, 4 - strlen($received));
    if (strlen($received) === 4) {
        Assert::same($received, 'ping');
        Assert::true(Event::del($argument));
    }
});
Assert::integer($fd);
Assert::true(Event::isset($socket));
Assert::true(Event::isset($fd, SWOOLE_EVENT_READ));
Assert::true(Event::set($fd, null, null, SWOOLE_EVENT_READ));
Assert::same(fwrite($writer, 'ping'), 4);
Event::wait();
Assert::same($received, 'ping');
Assert::false(Event::isset($fd));
unset($socket);
fclose($reader);
fclose($writer);
echo "DONE\n";
?>
--EXPECT--
DONE
