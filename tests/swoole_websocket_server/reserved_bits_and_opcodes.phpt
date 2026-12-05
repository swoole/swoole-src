--TEST--
swoole_websocket_server: reserved opcodes and RSV bits fail the connection
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Client;
use Swoole\WebSocket\Frame;
use Swoole\WebSocket\Server;

function ws_handshake(int $port): Client
{
    $cli = new Client(SWOOLE_SOCK_TCP);
    Assert::true($cli->connect('127.0.0.1', $port, 2));
    $cli->send("GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        . "Sec-WebSocket-Key: x3JJHMbDL1EzLkh9GBhXDw==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    Assert::contains($cli->recv(2), 'HTTP/1.1 101 Switching Protocols');
    return $cli;
}

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Co\run(function () use ($pm) {
        $cases = [
            'reserved opcode' => "\x83\x02ab",
            'rsv2' => "\xa1\x02ab",
            'rsv3' => "\x91\x02ab",
            'rsv1 without permessage-deflate' => "\xc1\x02ab",
            'rsv1 on continuation' => "\x01\x02ab\xc0\x02cd",
        ];
        foreach ($cases as $name => $frames) {
            $cli = ws_handshake($pm->getFreePort());
            // The invalid frame is followed by a valid one, which must never be echoed.
            $cli->send($frames . "\x81\x02ok");
            Assert::same($cli->recv(2), '', "{$name}: connection stays open");
            $cli->close();
        }
        // A well-formed frame on a fresh connection is still echoed.
        $cli = ws_handshake($pm->getFreePort());
        $cli->send("\x81\x02ab");
        Assert::same($cli->recv(2), "\x81\x02ab");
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
        $server->push($frame->fd, $frame->data);
    });
    $serv->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
