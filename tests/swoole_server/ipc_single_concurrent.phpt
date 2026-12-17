--TEST--
swoole_server: PROCESS isolates interleaved small and large frames from parallel clients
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
    Swoole\Coroutine::sleep(0.001);
    $server->send($fd, ipcFrame(hash('sha256', $data, true)));
}, function ($port) {
    $done = new Swoole\Coroutine\Channel(8);
    for ($peer = 0; $peer < 8; ++$peer) {
        go(function () use ($peer, $port, $done) {
            $client = ipcClient($port);
            for ($seq = 0; $seq < 24; ++$seq) {
                $length = [1, 2048, 80000, 31, 8192, 160000][($seq + $peer) % 6];
                $body = pack('NN', $peer, $seq) . str_repeat(chr($peer + $seq), $length);
                Assert::same(ipcExchange($client, $body), hash('sha256', ipcFrame($body), true));
            }
            $client->close();
            $done->push($peer);
        });
    }
    $peers = [];
    for ($i = 0; $i < 8; ++$i) {
        $peers[] = $done->pop(15);
    }
    sort($peers);
    Assert::same($peers, range(0, 7));
}, ['worker_num' => 2, 'reactor_num' => 2]);

echo "DONE\n";
?>
--EXPECT--
DONE
