--TEST--
swoole_event: native TCP listeners report pending accepts as readable
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Event;
use SwooleTest\Assert;

$listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
Assert::resource($listener);
stream_set_blocking($listener, false);
$accepted = null;
$calls = 0;
Assert::integer(Event::add($listener, static function ($stream) use (&$accepted, &$calls) {
    $calls++;
    $accepted = stream_socket_accept($stream, 0);
    Assert::resource($accepted);
    Assert::true(Event::del($stream));
}));
$client = stream_socket_client('tcp://' . stream_socket_get_name($listener, false), $errno, $error, 2);
Assert::resource($client);
Event::wait();
Assert::same($calls, 1);
Assert::resource($accepted);
Assert::false(Event::isset($listener));
fclose($accepted);
fclose($client);
fclose($listener);
echo "DONE\n";
?>
--EXPECT--
DONE
