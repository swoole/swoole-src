--TEST--
swoole_coroutine: suspended serialization magic methods retain their own state
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;

class YieldingSerialization
{
    public int $value = 42;

    public function __serialize(): array
    {
        go(function () {
            Assert::same(unserialize(serialize(['child' => 1])), ['child' => 1]);
        });
        Coroutine::yield();
        return ['value' => $this->value];
    }

    public function __unserialize(array $data): void
    {
        Coroutine::yield();
        $this->value = $data['value'];
    }
}

Swoole\Coroutine\run(function () {
    for ($i = 0; $i < 3; ++$i) {
        $cid = go(function () {
            $encoded = serialize(new YieldingSerialization());
            $decoded = unserialize($encoded);
            Assert::same($decoded->value, 42);
        });
        Assert::same(unserialize(serialize(['parent' => 1])), ['parent' => 1]);
        Assert::true(Coroutine::resume($cid));
        Assert::same(unserialize('O:8:"stdClass":0:{}') instanceof stdClass, true);
        Assert::true(Coroutine::resume($cid));
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
