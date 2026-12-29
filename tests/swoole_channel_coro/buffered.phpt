--TEST--
swoole_channel_coro: buffered operations preserve ownership and drain after close
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Channel;

Swoole\Coroutine\run(function () {
    foreach ([1, 3, 8] as $capacity) {
        $chan = new Channel($capacity);
        for ($i = 0; $i < 2 * $capacity; ++$i) {
            $object = (object) ['id' => $i];
            $ref = WeakReference::create($object);
            Assert::true($chan->push($object, 1));
            unset($object);
            Assert::same($chan->pop(1)->id, $i);
            Assert::same($ref->get(), null);
        }

        Assert::true($chan->push('last'));
        Assert::true($chan->close());
        Assert::false($chan->push('late'));
        Assert::same($chan->errCode, SWOOLE_CHANNEL_CLOSED);
        Assert::same($chan->pop(), 'last');
        Assert::false($chan->pop());
        Assert::same($chan->errCode, SWOOLE_CHANNEL_CLOSED);
    }
    echo "DONE\n";
});
?>
--EXPECT--
DONE
