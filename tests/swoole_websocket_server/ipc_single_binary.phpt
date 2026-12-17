--TEST--
swoole_websocket_server: PROCESS handles binary WebSocket frames across protocol and IPC size boundaries
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/ipc_single_packet.inc';

ipcServer(function ($server, $frame) {
    Assert::same($frame->opcode, WEBSOCKET_OPCODE_BINARY);
    $server->push($frame->fd, hash('sha256', $frame->data, true), WEBSOCKET_OPCODE_BINARY);
}, function ($port) {
    $client = new Swoole\Coroutine\Http\Client('127.0.0.1', $port);
    $client->set(['timeout' => 5]);
    Assert::true($client->upgrade('/'));
    foreach ([1, 125, 126, 4096, 65535, 65536, 131072, 3] as $length) {
        $data = str_repeat(chr($length % 256), $length);
        Assert::true($client->push($data, WEBSOCKET_OPCODE_BINARY));
        $frame = $client->recv(5);
        Assert::true($frame instanceof Swoole\WebSocket\Frame);
        Assert::same($frame->opcode, WEBSOCKET_OPCODE_BINARY);
        Assert::same($frame->data, hash('sha256', $data, true));
    }
    $client->close();
}, [], 'message');

echo "DONE\n";
?>
--EXPECT--
DONE
