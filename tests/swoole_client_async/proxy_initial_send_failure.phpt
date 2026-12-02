--TEST--
swoole_client_async: initial proxy handshake send failures report onError and release the client
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_class_not_exist(Swoole\Async\Client::class);
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
error_reporting(E_ALL & ~E_DEPRECATED);
Assert::setThrowException(true);
Co::set(['log_level' => SWOOLE_LOG_NONE]);

foreach (['socks5', 'http_proxy'] as $proxyType) {
    $proxy = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
    Assert::true(is_resource($proxy));
    $port = (int) substr(strrchr(stream_socket_get_name($proxy, false), ':'), 1);
    $client = new Swoole\Async\Client(SWOOLE_SOCK_TCP);
    // Reject even the first handshake packet without depending on TCP reset timing.
    $client->set([
        'socket_buffer_size' => 1,
        $proxyType . '_host' => '127.0.0.1',
        $proxyType . '_port' => $port,
    ]);
    $events = [];
    foreach (['connect', 'receive', 'close'] as $event) {
        $client->on($event, static function () use (&$events, $event) {
            $events[] = $event;
        });
    }
    $timedOut = false;
    $watchdog = Swoole\Timer::after(1000, static function () use ($client, &$timedOut) {
        $timedOut = true;
        $client->close();
    });
    $client->on('error', static function (Swoole\Async\Client $client) use (&$events, $watchdog) {
        $events[] = 'error';
        Assert::same($client->errCode, SWOOLE_ERROR_PACKAGE_LENGTH_TOO_LARGE);
        Assert::false($client->isConnected());
        Swoole\Timer::clear($watchdog);
    });
    // No connect timeout: the error must be delivered by the failed send itself.
    Assert::true($client->connect('127.0.0.1', 80, 0));
    Swoole\Event::wait();
    fclose($proxy);
    Assert::false($timedOut);
    Assert::same($events, ['error']);
}
echo "DONE\n";
?>
--EXPECT--
DONE
