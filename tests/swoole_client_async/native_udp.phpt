--TEST--
swoole_client_async: native reactor UDP round trips and close without a user callback
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';
use SwooleTest\Assert;

$server = stream_socket_server('udp://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND);
Assert::resource($server);
stream_set_blocking($server, false);
$port = (int) substr(strrchr(stream_socket_get_name($server, false), ':'), 1);
$received = 0;

Swoole\Event::add($server, static function ($server) {
    Assert::same(stream_socket_recvfrom($server, 1024, 0, $peer), 'ping');
    Assert::same(stream_socket_sendto($server, 'pong', 0, $peer), 4);
});
$client = new Swoole\Async\Client(SWOOLE_SOCK_UDP);
$reference = WeakReference::create($client);
$client->on('connect', static function ($client) {
    Assert::same($client->send('ping'), 4);
});
$client->on('receive', static function ($client, $data) use ($server, $port, &$received) {
    Assert::same($data, 'pong');
    Assert::same($client->getpeername(), ['port' => $port, 'host' => '127.0.0.1']);
    if (++$received === 2) {
        Assert::true($client->close());
        Swoole\Event::del($server);
    } else {
        Assert::same($client->send('ping'), 4);
    }
});
Assert::true($client->connect('127.0.0.1', $port));
unset($client);
Swoole\Event::wait();
fclose($server);
Assert::same($received, 2);
Assert::null($reference->get());
echo "DONE\n";
?>
--EXPECT--
DONE
