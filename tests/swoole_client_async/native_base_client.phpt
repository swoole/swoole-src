--TEST--
swoole_client_async: native base client registration and synchronous TCP I/O
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';
use SwooleTest\Assert;

Assert::true(class_exists(Swoole\Async\Client::class, false));
foreach (['SWOOLE_SYNC', 'SWOOLE_ASYNC', 'SWOOLE_KEEP'] as $name) {
    Assert::integer(constant($name));
}
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
Assert::resource($server);
$port = (int) substr(strrchr(stream_socket_get_name($server, false), ':'), 1);
$client = new Swoole\Client(SWOOLE_SOCK_TCP | SWOOLE_SYNC);
Assert::true($client->connect('127.0.0.1', $port, 2));
$peer = stream_socket_accept($server, 2);
Assert::resource($peer);
Assert::same($client->send('ping'), 4);
Assert::same(stream_get_contents($peer, 4), 'ping');
Assert::same(fwrite($peer, 'pong'), 4);
Assert::same($client->recv(4, Swoole\Client::MSG_WAITALL), 'pong');
Assert::true($client->close());
fclose($peer);
fclose($server);
echo "DONE\n";
?>
--EXPECT--
DONE
