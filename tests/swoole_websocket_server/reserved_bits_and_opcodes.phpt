--TEST--
swoole_websocket_server: reserved opcodes and RSV bits fail the connection
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Client;
use Swoole\Coroutine\Http\Client as HttpClient;
use Swoole\Coroutine\Socket;
use Swoole\WebSocket\Frame;
use Swoole\WebSocket\Server;

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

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
            $cli->send($frames);
            $received = $cli->recv(2);
            Assert::true($received === '' || $received === false, "{$name}: connection stays open");
            $cli->close();
        }
        // A well-formed frame on a fresh connection is still echoed.
        $cli = ws_handshake($pm->getFreePort());
        $cli->send("\x81\x02ab");
        Assert::same($cli->recv(2), "\x81\x02ab");
        $cli->close();

        // The client side rejects a reserved opcode from the server as a protocol error.
        $listener = new Socket(AF_INET, SOCK_STREAM, 0);
        Assert::true($listener->bind('127.0.0.1', 0));
        Assert::true($listener->listen());
        go(function () use ($listener) {
            $conn = $listener->accept(2);
            $request = $conn->recv(65536, 2);
            Assert::same(preg_match('/Sec-WebSocket-Key: (\S+)/i', $request, $m), 1);
            $accept = base64_encode(sha1($m[1] . WS_GUID, true));
            $conn->send("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                . "Sec-WebSocket-Accept: {$accept}\r\n\r\n");
            // Wait for the client's frame so the bad frame is not read together with the 101 response.
            Assert::notEmpty($conn->recv(1024, 2));
            $conn->send("\x83\x02ab");
            Co::sleep(0.2);
            $conn->close();
            $listener->close();
        });
        $http = new HttpClient('127.0.0.1', $listener->getsockname()['port']);
        Assert::true($http->upgrade('/'));
        Assert::true($http->push('hi'));
        Assert::false($http->recv(2));
        Assert::same(swoole_last_error(), SWOOLE_ERROR_PROTOCOL_ERROR);
        $http->close();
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
