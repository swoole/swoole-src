--TEST--
swoole_websocket_server: an HTTP request pipelined behind the handshake is not delivered as a message
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;
use Swoole\WebSocket\Frame;
use Swoole\WebSocket\Server;
use SwooleTest\ProcessManager;

foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    $pm = new ProcessManager();
    $pm->parentFunc = function () use ($pm) {
        Co\run(function () use ($pm) {
            $socket = new Socket(AF_INET, SOCK_STREAM, 0);
            Assert::true($socket->connect('127.0.0.1', $pm->getFreePort(), 3));
            // Both requests arrive together, before the server has answered the upgrade.
            $socket->sendAll("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                . "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " . base64_encode(random_bytes(16)) . "\r\n\r\n"
                . "POST /pipelined HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\nhello");
            $response = '';
            while (!str_contains($response, "\r\n\r\n")) {
                $chunk = $socket->recv(8192, 3);
                Assert::notEmpty($chunk);
                $response .= $chunk;
            }
            Assert::contains($response, '101 Switching Protocols');
            $rest = substr($response, strpos($response, "\r\n\r\n") + 4);

            // masked text frame "real"
            $socket->sendAll("\x81\x84\x00\x00\x00\x00real");
            while (strlen($rest) < 2 || strlen($rest) < 2 + ord($rest[1])) {
                $chunk = $socket->recv(8192, 3);
                Assert::notEmpty($chunk);
                $rest .= $chunk;
            }
            // The only message the callback saw is the real frame.
            Assert::same(Frame::unpack($rest)->data, '1:real');
            $socket->close();
        });
        $pm->kill();
        echo "DONE\n";
    };
    $pm->childFunc = function () use ($pm, $mode) {
        $server = new Server('127.0.0.1', $pm->getFreePort(), $mode);
        $server->set(['worker_num' => 1, 'log_file' => '/dev/null']);
        $server->on('workerStart', function () use ($pm) {
            $pm->wakeup();
        });
        $server->on('message', function (Server $server, Frame $frame) {
            $server->push($frame->fd, $frame->opcode . ':' . $frame->data);
        });
        $server->start();
    };
    $pm->childFirst();
    $pm->run();
}
?>
--EXPECT--
DONE
DONE
