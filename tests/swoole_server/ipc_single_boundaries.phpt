--TEST--
swoole_server: PROCESS echoes binary frames around the IPC datagram boundary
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
    Assert::true($server->send($fd, $data));
}, function ($port) {
    $client = ipcClient($port);
    // Total frame lengths include the four-byte length field.
    foreach ([5, 8, 255, 4096, 65535 - 40, 65536 - 40, 65537 - 40, 65536, 131072, 7] as $size) {
        $body = substr(str_repeat("\0\xff\x80x", intdiv($size, 4) + 1), 0, $size - 4);
        Assert::same(ipcExchange($client, $body), $body);
    }
    $client->close();
});

echo "DONE\n";
?>
--EXPECT--
DONE
