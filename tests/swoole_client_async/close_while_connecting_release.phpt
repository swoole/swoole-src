--TEST--
swoole_client_async: closing a pending connection releases the client without callbacks
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
error_reporting(E_ALL & ~E_DEPRECATED);

$server = stream_socket_server('tcp://127.0.0.1:0');
Assert::resource($server);
$port = (int) substr(strrchr(stream_socket_get_name($server, false), ':'), 1);
$client = new Swoole\Async\Client(SWOOLE_SOCK_TCP);
foreach (['connect', 'receive', 'error', 'close'] as $event) {
    $client->on($event, static function () use ($event) {
        echo "unexpected $event\n";
    });
}

// Cancel before the reactor dispatches connect, then reuse the same client.
for ($i = 0; $i < 2; $i++) {
    Assert::true($client->connect('127.0.0.1', $port));
    Assert::false($client->isConnected());
    Assert::true($client->close());
    Assert::same($client->sock, -1);
}
Assert::false(@$client->close());
$ref = WeakReference::create($client);
unset($client);
Assert::null($ref->get());

Swoole\Event::wait();
fclose($server);
echo "DONE\n";
?>
--EXPECT--
DONE
