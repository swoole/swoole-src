--TEST--
swoole_server: PROCESS retains event objects and binary data after subsequent reads
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/ipc_single_packet.inc';

ipcServer(function ($server, $event) {
    static $saved = [];
    if (substr($event->data, 4) === 'verify') {
        $digests = '';
        foreach ($saved as $item) {
            $digests .= hash('sha256', $item->data, true);
        }
        $saved = [];
        $server->send($event->fd, ipcFrame($digests));
    } else {
        $saved[] = $event;
        $server->send($event->fd, ipcFrame('stored'));
    }
}, function ($port) {
    $client = ipcClient($port);
    for ($round = 0; $round < 2; ++$round) {
        $expected = '';
        for ($i = 0; $i < 48; ++$i) {
            $body = pack('NN', $round, $i) . str_repeat(chr($i), $i === 20 ? 70000 : 512);
            Assert::same(ipcExchange($client, $body), 'stored');
            $expected .= hash('sha256', ipcFrame($body), true);
        }
        Assert::same(ipcExchange($client, 'verify'), $expected);
    }
    $client->close();
}, ['event_object' => true]);

echo "DONE\n";
?>
--EXPECT--
DONE
