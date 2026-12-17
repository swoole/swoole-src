--TEST--
swoole_server: PROCESS copies UDP payloads before releasing the single chunk
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/ipc_single_packet.inc';

ipcServer(function ($server, $data, $peer) {
    static $previous = '';
    $reply = hash('sha256', $previous . $data, true);
    $previous = $data;
    $server->sendto($peer['address'], $peer['port'], $reply);
}, function ($port) {
    $client = new Swoole\Coroutine\Client(SWOOLE_SOCK_UDP);
    Assert::true($client->connect('127.0.0.1', $port, 5));
    $previous = '';
    foreach ([1, 64, 1024, 8192, 17, 1024, 1] as $length) {
        $payload = str_repeat(chr($length % 251), $length);
        Assert::same($client->send($payload), $length);
        Assert::same($client->recv(5), hash('sha256', $previous . $payload, true));
        $previous = $payload;
    }
    $client->close();
}, [], 'packet');

echo "DONE\n";
?>
--EXPECT--
DONE
