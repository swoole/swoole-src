--TEST--
swoole_runtime: stream_select preserves per-set keys, duplicates, order and native ready counts
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Runtime;
use SwooleTest\Assert;

function tcpPair(): array
{
    $listener = stream_socket_server('tcp://127.0.0.1:0');
    $client = stream_socket_client('tcp://' . stream_socket_get_name($listener, false));
    $peer = stream_socket_accept($listener);
    fclose($listener);
    return [$client, $peer];
}

Swoole\Coroutine\run(function () {
    foreach ([0, SWOOLE_HOOK_STREAM_SELECT] as $hooks) {
        Runtime::enableCoroutine($hooks);
        [$a, $peerA] = tcpPair();
        [$b, $peerB] = tcpPair();
        fwrite($peerA, 'a');
        fwrite($peerB, 'b');
        // TCP delivery may be deferred even when both writes have completed.
        foreach ([$a, $b] as $stream) {
            $read = [$stream];
            $write = $except = null;
            Assert::same(stream_select($read, $write, $except, 1), 1);
        }
        foreach ([0, 1] as $seconds) {
            $read = ['read-B' => $b, 42 => $a, 'read-A-again' => $a];
            $write = [7 => $a, 'write-B' => $b];
            $except = ['never' => $a];
            Assert::same(stream_select($read, $write, $except, $seconds), 4);
            Assert::same($read, ['read-B' => $b, 42 => $a, 'read-A-again' => $a]);
            Assert::same($write, [7 => $a, 'write-B' => $b]);
            Assert::same($except, []);
        }
        Assert::same(fread($b, 1), 'b');
        // PHP filters aliased output arguments in read/write/except order.
        $both = ['a' => $a, 'b' => $b];
        $except = null;
        Assert::same(stream_select($both, $both, $except, 1), 3);
        Assert::same($both, ['a' => $a]);
        fclose($a);
        fclose($peerA);
        fclose($b);
        fclose($peerB);
    }

    Runtime::enableCoroutine(SWOOLE_HOOK_STREAM_SELECT);
    [$client, $peer] = tcpPair();
    Coroutine::create(function () use ($peer) {
        Coroutine::sleep(0.001);
        fwrite($peer, 'x');
    });
    $read = [19 => $client, 'duplicate' => $client];
    $write = $except = null;
    Assert::same(stream_select($read, $write, $except, 1), 1);
    Assert::same($read, [19 => $client, 'duplicate' => $client]);
    Assert::same($write, null);
    Assert::same($except, null);
    Assert::same(fread($client, 1), 'x');
    $read = ['timeout' => $client];
    Assert::same(stream_select($read, $write, $except, 0, 1000), 0);
    Assert::same($read, []);
    fclose($client);
    fclose($peer);
});
echo "DONE\n";
?>
--EXPECT--
DONE
