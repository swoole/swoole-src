--TEST--
swoole_channel_coro: cancellation and timeout preserve FIFO for both waiting queues
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;

Coroutine\run(function () {
    foreach ([false, true] as $push) {
        $chan = new Channel(1);
        $expired = new Channel(1);
        $counter = $push ? 'producer_num' : 'consumer_num';
        if ($push) {
            $chan->push('initial');
        }
        $done = [];
        $wait = function ($id) use ($chan, $push, $expired, &$done) {
            $timeout = $id === 2 ? 0.01 : 5;
            $result = $push ? $chan->push($id, $timeout) : $chan->pop($timeout);
            if ($result === false) {
                $done[$id] = $chan->errCode;
                if ($id === 2) {
                    $expired->push(true);
                }
            } else {
                $done[$id] = $result;
            }
        };
        $ids = [];
        for ($i = 0; $i < 7; ++$i) {
            $ids[] = go($wait, $i);
        }
        Assert::same($chan->stats()[$counter], 7);
        // Remove the middle, head and tail, then append after the removed tail.
        foreach ([3, 0, 6] as $id) {
            Assert::true(Coroutine::cancel($ids[$id]));
            Assert::same($done[$id], SWOOLE_CHANNEL_CANCELED);
        }
        go($wait, 7);
        Assert::same($chan->stats()[$counter], 5);
        Assert::true($expired->pop(5));
        Assert::same($done[2], SWOOLE_CHANNEL_TIMEOUT);
        Assert::same($chan->stats()[$counter], 4);

        if ($push) {
            Assert::same($chan->pop(), 'initial');
        }
        foreach ([1, 4, 5, 7] as $id) {
            if ($push) {
                Assert::same($chan->pop(), $id);
            } else {
                Assert::true($chan->push($id));
            }
            Assert::same($done[$id], $push ? true : $id);
        }
        Assert::same(array_keys($done), [3, 0, 6, 2, 1, 4, 5, 7]);
        Assert::same($chan->stats()[$counter], 0);
        Assert::true($chan->isEmpty());
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
