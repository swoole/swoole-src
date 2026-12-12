--TEST--
swoole_event: native TCP read/write notifications, event masks and descriptor removal
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/api/event_tcp_pair.php';

use Swoole\Event;
use SwooleTest\Assert;
use function SwooleTest\event_tcp_pair;

[$reader, $writer] = event_tcp_pair();
$seen = [];
$reply = '';
$request = '';
$fd = Event::add($reader, static function ($stream) use (&$reply, &$seen) {
    $reply .= fread($stream, 4 - strlen($reply));
    if (strlen($reply) < 4) {
        return;
    }
    Assert::same($reply, 'pong');
    $seen[] = 'read';
    Assert::true(Event::del($stream));
    Assert::false(Event::isset($stream));
    Assert::false(Event::del($stream));
}, static function ($stream) use (&$seen) {
    $seen[] = 'write';
    Assert::true(Event::write($stream, 'ping'));
    // Null keeps both registered callbacks while switching from write to read interest.
    Assert::true(Event::set($stream, null, null, SWOOLE_EVENT_READ));
    Assert::true(Event::isset($stream, SWOOLE_EVENT_READ));
    Assert::false(Event::isset($stream, SWOOLE_EVENT_WRITE));
}, SWOOLE_EVENT_WRITE);
Assert::integer($fd);
Assert::true(Event::isset($fd, SWOOLE_EVENT_WRITE));
Assert::false(Event::isset($fd, SWOOLE_EVENT_READ));

Assert::integer(Event::add($writer, static function ($stream) use (&$request, &$seen) {
    $request .= fread($stream, 4 - strlen($request));
    if (strlen($request) < 4) {
        return;
    }
    Assert::same($request, 'ping');
    $seen[] = 'peer';
    Assert::true(Event::write($stream, 'pong'));
    Assert::true(Event::del($stream));
}));
Event::wait();
Assert::same($seen, ['write', 'peer', 'read']);
Assert::false(Event::isset($fd));
// Event::del() and loop destruction must leave the user's streams open.
Assert::resource($reader);
Assert::resource($writer);
fclose($reader);
fclose($writer);
echo "DONE\n";
?>
--EXPECT--
DONE
