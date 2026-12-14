--TEST--
swoole_client_async: native reactor reports connect failure once and releases callbacks with and without DNS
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

// On macOS a bound, non-listening port can time out instead of refusing the connection.
$macOS = PHP_OS_FAMILY === 'Darwin';
$expectedErrors = $macOS ? [SOCKET_ECONNREFUSED, SOCKET_ETIMEDOUT] : [SOCKET_ECONNREFUSED];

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
    $client->on('error', static function ($client) use ($state, &$errors, $expectedErrors) {
        Assert::false($client->isConnected());
        Assert::oneOf($client->errCode, $expectedErrors);
        $errors++;
    });
    Assert::true($client->connect($host, $port, $macOS ? 1 : 5));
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
