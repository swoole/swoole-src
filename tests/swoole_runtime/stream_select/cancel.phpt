--TEST--
swoole_runtime/stream_select: cancellation releases the stream for the next wait
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';
require __DIR__ . '/../../include/api/wait_event_test.php';

use Swoole\Coroutine;

Coroutine::set(['hook_flags' => SWOOLE_HOOK_STREAM_FUNCTION]);
Coroutine\run(function () {
    [$client, $peer] = wait_event_test_pair();
    foreach ([1, null] as $timeout) {
        $cid = go(function () use ($client, $timeout) {
            $read = [$client];
            $write = $except = null;
            Assert::same(stream_select($read, $write, $except, $timeout), 0);
            Assert::true(Coroutine::isCanceled());
            Assert::same($read, []);
        });
        Assert::true(Coroutine::cancel($cid));
        Assert::false(Coroutine::exists($cid));

        Swoole\Timer::after(5, function () use ($peer) {
            Assert::same(fwrite($peer, 'x'), 1);
        });
        $read = [$client];
        $write = $except = null;
        Assert::same(stream_select($read, $write, $except, 1), 1);
        Assert::same(fread($client, 1), 'x');
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
