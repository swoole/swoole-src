--TEST--
swoole_coroutine: list iterator constructor retains its snapshot
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
Swoole\Coroutine\run(function () {
    $current = Swoole\Coroutine::getCid();
    $child = Swoole\Coroutine::create(function () {
        Swoole\Coroutine::yield();
    });
    $iterator = Swoole\Coroutine::list();
    $expected = [$current, $child];
    sort($expected);
    $actual = array_values(iterator_to_array($iterator));
    sort($actual);
    var_dump($actual === $expected);
    Swoole\Coroutine::resume($child);
    // The iterator still owns the constructor's array after the child exits.
    $actual = array_values(iterator_to_array($iterator));
    sort($actual);
    var_dump($actual === $expected);
});
?>
--EXPECT--
bool(true)
bool(true)
