--TEST--
swoole_server: PROCESS preserves a suspended onReceive argument across consecutive packets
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
    static $gate;
    if (substr($data, 4, 4) === 'hold') {
        $gate = new Swoole\Coroutine\Channel(1);
        $server->send($fd, ipcFrame('waiting'));
        Assert::same($gate->pop(10), 'resume');
        $server->send($fd, $data);
    } elseif (substr($data, 4) === 'release') {
        $gate->push('resume');
        $server->send($fd, ipcFrame('done'));
    } else {
        $server->send($fd, $data);
    }
}, function ($port) {
    $held = ipcClient($port);
    $other = ipcClient($port);
    $original = 'hold' . str_repeat("\0A", 1024);
    Assert::same(ipcExchange($held, $original), 'waiting');
    for ($i = 0; $i < 64; ++$i) {
        $body = str_repeat(chr($i), $i === 31 ? 131072 : strlen($original));
        Assert::same(ipcExchange($other, $body), $body);
    }
    Assert::same(ipcExchange($other, 'release'), 'done');
    Assert::same($held->recv(5), ipcFrame($original));
    $held->close();
    $other->close();
});

echo "DONE\n";
?>
--EXPECT--
DONE
