--TEST--
swoole_event: native UDP notifications preserve datagrams across repeated round trips
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Event;
use SwooleTest\Assert;

$server = stream_socket_server('udp://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND);
Assert::resource($server);
$client = stream_socket_client('udp://' . stream_socket_get_name($server, false), $errno, $error, 2);
Assert::resource($client);
stream_set_blocking($server, false);
stream_set_blocking($client, false);
$datagrams = [];
$replies = [];
Assert::integer(Event::add($server, static function ($stream) use (&$datagrams) {
    $data = stream_socket_recvfrom($stream, 1024, 0, $peer);
    $datagrams[] = $data;
    Assert::same(stream_socket_sendto($stream, strtoupper($data), 0, $peer), strlen($data));
}));
Assert::integer(Event::add($client, static function ($stream) use ($server, &$replies) {
    $replies[] = stream_socket_recvfrom($stream, 1024);
    if (count($replies) === 1) {
        Assert::true(Event::write($stream, 'second'));
    } else {
        Assert::true(Event::del($stream));
        Assert::true(Event::del($server));
    }
}));
Assert::true(Event::write($client, 'first'));
Event::wait();
Assert::same($datagrams, ['first', 'second']);
Assert::same($replies, ['FIRST', 'SECOND']);
fclose($client);
fclose($server);
echo "DONE\n";
?>
--EXPECT--
DONE
