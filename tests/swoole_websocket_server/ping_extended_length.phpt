--TEST--
swoole_websocket_server: PING with a non-minimal extended length is echoed byte for byte
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Client;
use Swoole\WebSocket\Frame;
use Swoole\WebSocket\Server;

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Co\run(function () use ($pm) {
        $cli = new Client(SWOOLE_SOCK_TCP);
        Assert::true($cli->connect('127.0.0.1', $pm->getFreePort(), 2));
        $cli->send("GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            . "Sec-WebSocket-Key: x3JJHMbDL1EzLkh9GBhXDw==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        Assert::contains($cli->recv(2), 'HTTP/1.1 101 Switching Protocols');

        $pong = "\x8a\x05hello";
        // 16-bit extended length for a 5-byte payload, unmasked.
        $cli->send("\x89\x7e\x00\x05hello");
        Assert::same($cli->recv(2), $pong);
        // The same payload masked, with a 64-bit extended length.
        $mask = "\x01\x02\x03\x04";
        $cli->send("\x89\xff" . pack('J', 5) . $mask . ('hello' ^ str_repeat($mask, 2)));
        Assert::same($cli->recv(2), $pong);
        $cli->close();
        echo "DONE\n";
    });
    $pm->kill();
};
$pm->childFunc = function () use ($pm) {
    $serv = new Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $serv->set(['log_file' => '/dev/null']);
    $serv->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $serv->on('message', function (Server $server, Frame $frame) {
    });
    $serv->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
