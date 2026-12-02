--TEST--
swoole_client_async: nonblocking UDP receives preserve datagrams and peer metadata
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_class_not_exist(Swoole\Async\Client::class);
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
error_reporting(E_ALL & ~E_DEPRECATED);

$server = stream_socket_server('udp://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND);
Assert::assert(is_resource($server));
stream_set_blocking($server, false);
$address = stream_socket_get_name($server, false);
$port = (int) substr($address, strrpos($address, ':') + 1);
$received = 0;

Swoole\Event::add($server, function ($server) {
    $data = stream_socket_recvfrom($server, 1024, 0, $peer);
    Assert::same($data, 'request');
    Assert::same(stream_socket_sendto($server, 'reply', 0, $peer), 5);
});

$client = new Swoole\Async\Client(SWOOLE_SOCK_UDP);
$client->on('connect', function ($client) {
    Assert::same($client->send('request'), 7);
});
$client->on('receive', function ($client, string $data) use ($server, $port, &$received) {
    Assert::same($data, 'reply');
    Assert::same($client->getpeername(), ['port' => $port, 'host' => '127.0.0.1']);
    if (++$received === 2) {
        Assert::true($client->close());
        Swoole\Event::del($server);
    } else {
        Assert::same($client->send('request'), 7);
    }
});

Assert::true($client->connect('127.0.0.1', $port));
Swoole\Event::wait();
fclose($server);
Assert::same($received, 2);
echo "DONE\n";
?>
--EXPECT--
DONE
