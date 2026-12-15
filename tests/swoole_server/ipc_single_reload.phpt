--TEST--
swoole_server: PROCESS receives new single packets after replacing a worker
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/ipc_single_packet.inc';

$generation = new Swoole\Atomic();
ipcServer(function ($server, $fd, $rid, $data) {
    if (substr($data, 4) === 'reload') {
        $server->send($fd, ipcFrame((string) getmypid()));
        Assert::true($server->reload());
        return;
    }
    $server->send($fd, ipcFrame(getmypid() . ':' . hash('sha256', $data)));
}, function ($port) use ($generation) {
    $client = ipcClient($port);
    $body = str_repeat("before\0", 64);
    [$pid, $hash] = explode(':', ipcExchange($client, $body), 2);
    Assert::same($hash, hash('sha256', ipcFrame($body)));
    Assert::same(ipcExchange($client, 'reload'), $pid);
    $client->close();

    $deadline = microtime(true) + 10;
    while ($generation->get() < 2 && microtime(true) < $deadline) {
        Swoole\Coroutine::sleep(0.01);
    }
    Assert::same($generation->get(), 2);
    $client = ipcClient($port);
    foreach ([7, 90000, 1024] as $size) {
        $body = str_repeat('z', $size);
        [$replacement, $hash] = explode(':', ipcExchange($client, $body), 2);
        Assert::notSame($replacement, $pid);
        Assert::same($hash, hash('sha256', ipcFrame($body)));
    }
    $client->close();
}, [], 'receive', $generation);

echo "DONE\n";
?>
--EXPECT--
DONE
