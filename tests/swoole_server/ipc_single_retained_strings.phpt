--TEST--
swoole_server: PROCESS retains raw onReceive strings across disconnects and PHP copy-on-write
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
    static $saved = [];
    if (substr($data, 4) === 'read') {
        $result = '';
        foreach ($saved as $packet) {
            $result .= hash('sha256', $packet, true);
        }
        $saved = [];
        $server->send($fd, ipcFrame($result));
        return;
    }
    $saved[] = $data;
    $data[4] = '!';
    $server->send($fd, $data);
}, function ($port) {
    $expected = '';
    for ($i = 0; $i < 24; ++$i) {
        $client = ipcClient($port);
        $body = pack('N', $i) . str_repeat(chr($i), $i % 8 === 0 ? 70000 : 512);
        $expected .= hash('sha256', ipcFrame($body), true);
        Assert::same(ipcExchange($client, $body), '!' . substr($body, 1));
        $client->close();
    }
    $client = ipcClient($port);
    Assert::same(ipcExchange($client, 'read'), $expected);
    $client->close();
});

echo "DONE\n";
?>
--EXPECT--
DONE
