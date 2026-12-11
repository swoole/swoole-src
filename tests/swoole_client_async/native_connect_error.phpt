--TEST--
swoole_client_async: native reactor connection refusal and DNS release callbacks exactly once
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';
use SwooleTest\Assert;

// Reserve a TCP port without listening so failure cannot race another listener.
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND);
Assert::resource($server);
$port = (int) substr(strrchr(stream_socket_get_name($server, false), ':'), 1);

foreach (['127.0.0.1', 'localhost'] as $host) {
    $errors = 0;
    $state = new stdClass;
    $stateReference = WeakReference::create($state);
    $client = new Swoole\Async\Client(SWOOLE_SOCK_TCP);
    $clientReference = WeakReference::create($client);
    foreach (['connect', 'receive', 'close'] as $event) {
        $client->on($event, static function () use ($event) {
            throw new RuntimeException("Unexpected $event callback");
        });
    }
    $client->on('error', static function ($client) use ($state, &$errors) {
        Assert::false($client->isConnected());
        Assert::greaterThan($client->errCode, 0);
        Assert::contains(strtolower(swoole_strerror($client->errCode)), 'refused');
        $errors++;
    });
    Assert::true($client->connect($host, $port, 5));
    unset($client, $state);
    Swoole\Event::wait();
    Assert::same($errors, 1);
    Assert::null($clientReference->get());
    Assert::null($stateReference->get());
}
fclose($server);
echo "DONE\n";
?>
--EXPECT--
DONE
