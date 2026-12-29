--TEST--
swoole_client_async: native reactor TCP connect, fragmented framing, pause/resume and callback release
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';
use SwooleTest\Assert;

$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
Assert::resource($server);
stream_set_blocking($server, false);
$port = (int) substr(strrchr(stream_socket_get_name($server, false), ':'), 1);

Swoole\Event::add($server, static function ($server) {
    $peer = stream_socket_accept($server, 0);
    Assert::resource($peer);
    stream_set_blocking($peer, false);
    Swoole\Event::del($server);
    $request = '';
    Swoole\Event::add($peer, static function ($peer) use (&$request) {
        $request .= fread($peer, 4 - strlen($request));
        if (strlen($request) < 4) {
            return;
        }
        Assert::same($request, 'ping');
        Swoole\Event::del($peer);
        $frames = pack('N', 3) . 'one' . pack('N', 3) . 'two';
        Assert::same(fwrite($peer, substr($frames, 0, 2)), 2);
        Swoole\Timer::after(10, static function () use ($peer, $frames) {
            Assert::same(fwrite($peer, substr($frames, 2)), strlen($frames) - 2);
            fclose($peer);
        });
    });
});

$events = [];
$received = 0;
$state = new stdClass;
$stateReference = WeakReference::create($state);
$client = new Swoole\Async\Client(SWOOLE_SOCK_TCP);
$clientReference = WeakReference::create($client);
Assert::true($client instanceof Swoole\Client);
$client->set(['open_length_check' => true, 'package_length_type' => 'N',
    'package_length_offset' => 0, 'package_body_offset' => 4]);
$client->on('connect', static function ($client) use (&$events) {
    Assert::true($client->isConnected());
    $events[] = 'connect';
    Assert::same($client->send('ping'), 4);
});
$client->on('receive', static function ($client, $data) use (&$received) {
    Assert::same($data, pack('N', 3) . (++$received === 1 ? 'one' : 'two'));
    if ($received === 1) {
        Assert::true($client->sleep());
        Swoole\Timer::after(10, static function () use ($client) {
            Assert::true($client->wakeup());
        });
    } else {
        Assert::true($client->close());
    }
});
$client->on('close', static function ($client) use ($state, &$events) {
    Assert::false($client->isConnected());
    $events[] = 'close';
});
$client->on('error', static function ($client) {
    throw new RuntimeException('Unexpected connect error: ' . $client->errCode);
});
Assert::true($client->connect('127.0.0.1', $port, 2));
unset($client, $state);
Swoole\Event::wait();
fclose($server);
Assert::same($events, ['connect', 'close']);
Assert::same($received, 2);
Assert::null($clientReference->get());
Assert::null($stateReference->get());
echo "DONE\n";
?>
--EXPECT--
DONE
