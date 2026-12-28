--TEST--
swoole_websocket_server: a ping with an extended payload length is rejected
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;
use Swoole\WebSocket\Frame;
use Swoole\WebSocket\Server;
use SwooleTest\ProcessManager;

const MASK_KEY = "\x11\x22\x33\x44";

// $lengthBytes: 0 = 7-bit length, 2 = 16-bit extended length, 8 = 64-bit extended length
function client_frame(int $opcode, string $payload, int $lengthBytes): string
{
    $length = strlen($payload);
    $header = chr(0x80 | $opcode);
    if ($lengthBytes === 0) {
        $header .= chr(0x80 | $length);
    } elseif ($lengthBytes === 2) {
        $header .= chr(0x80 | 126) . pack('n', $length);
    } else {
        $header .= chr(0x80 | 127) . pack('J', $length);
    }
    $masked = '';
    for ($i = 0; $i < $length; $i++) {
        $masked .= $payload[$i] ^ MASK_KEY[$i % 4];
    }
    return $header . MASK_KEY . $masked;
}

function read_frame(Socket $socket): Frame|false
{
    $header = $socket->recvAll(2, 3);
    if (strlen((string) $header) !== 2) {
        return false;
    }
    $length = ord($header[1]) & 0x7F;
    $extended = '';
    if ($length === 126) {
        $extended = $socket->recvAll(2, 3);
        $length = unpack('n', $extended)[1];
    }
    $payload = $length > 0 ? $socket->recvAll($length, 3) : '';
    return Frame::unpack($header . $extended . $payload);
}

function ws_connect(int $port): Socket
{
    $socket = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($socket->connect('127.0.0.1', $port, 3));
    $socket->sendAll("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        . "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " . base64_encode(random_bytes(16)) . "\r\n\r\n");
    $response = '';
    while (!str_contains($response, "\r\n\r\n")) {
        $chunk = $socket->recv(8192, 3);
        Assert::notEmpty($chunk);
        $response .= $chunk;
    }
    Assert::contains($response, '101 Switching Protocols');
    return $socket;
}

foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    $pm = new ProcessManager();
    $pm->parentFunc = function () use ($pm) {
        Co\run(function () use ($pm) {
            // RFC 6455 5.2 and 5.5: a control frame uses the 7-bit length only.
            $cases = [
                [str_repeat('a', 10), 0, true],
                [str_repeat('b', 125), 0, true],
                [str_repeat('c', 10), 2, false],
                [str_repeat('d', 124), 2, false],
                [str_repeat('e', 125), 2, false],
                [str_repeat('f', 125), 8, false],
            ];
            foreach ($cases as [$payload, $lengthBytes, $accepted]) {
                $socket = ws_connect($pm->getFreePort());
                $wire = client_frame(WEBSOCKET_OPCODE_PING, $payload, $lengthBytes);
                Assert::same($socket->sendAll($wire), strlen($wire));
                if ($accepted) {
                    $frame = read_frame($socket);
                    Assert::isInstanceOf($frame, Frame::class);
                    Assert::same($frame->opcode, WEBSOCKET_OPCODE_PONG);
                    Assert::same($frame->data, $payload);
                } else {
                    // The connection is closed without a pong.
                    $data = $socket->recv(1, 3);
                    if ($data === false) {
                        Assert::same($socket->errCode, SOCKET_ECONNRESET);
                    } else {
                        Assert::same($data, '');
                    }
                }
                $socket->close();
            }

            // The server keeps working after the rejected frames.
            $socket = ws_connect($pm->getFreePort());
            $payload = str_repeat('t', 126);
            $socket->sendAll(client_frame(WEBSOCKET_OPCODE_TEXT, $payload, 2));
            $frame = read_frame($socket);
            Assert::isInstanceOf($frame, Frame::class);
            Assert::same($frame->opcode, WEBSOCKET_OPCODE_TEXT);
            Assert::same($frame->data, $payload);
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
            $server->push($frame->fd, $frame->data);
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
