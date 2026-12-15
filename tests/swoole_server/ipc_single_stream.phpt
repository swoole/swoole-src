--TEST--
swoole_server: PROCESS separates coalesced frames and fragmented length headers
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/ipc_single_packet.inc';

ipcServer(function ($server, $fd, $rid, $data) {
    $server->send($fd, ipcFrame(hash('sha256', $data, true)));
}, function ($port) {
    $client = ipcClient($port);
    $frames = [];
    for ($i = 1; $i <= 64; ++$i) {
        $frames[] = ipcFrame(pack('N', $i) . str_repeat(chr($i), $i === 32 ? 90000 : $i));
    }
    $wire = implode('', $frames);
    foreach ([1, 2, 5, 8192] as $size) {
        Assert::same($client->send(substr($wire, 0, $size)), $size);
        $wire = substr($wire, $size);
        Swoole\Coroutine::sleep(0.001);
    }
    Assert::same($client->send($wire), strlen($wire));
    foreach ($frames as $frame) {
        Assert::same($client->recv(5), ipcFrame(hash('sha256', $frame, true)));
    }
    $client->close();
});

echo "DONE\n";
?>
--EXPECT--
DONE
