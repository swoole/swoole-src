--TEST--
swoole_client_async: close() inside onError does not release the client twice
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$client = new Swoole\Async\Client(SWOOLE_SOCK_TCP);
$ref = WeakReference::create($client);
$client->on('connect', static function () {
    echo "unexpected connect\n";
});
$client->on('receive', static function () {
});
$client->on('close', static function () {
    echo "unexpected close\n";
});
$client->on('error', static function (Swoole\Async\Client $cli) {
    Assert::false($cli->close());
    echo "error\n";
});

// Port 1 on loopback is refused asynchronously.
$client->connect('127.0.0.1', 1, 1);
unset($client);
Swoole\Event::wait();
Assert::null($ref->get());
echo "DONE\n";
?>
--EXPECT--
error
DONE
