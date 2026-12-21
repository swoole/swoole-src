--TEST--
swoole_coroutine: current stats
--SKIPIF--
<?php require  __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Assert::same(Co::stats()['coroutine_num'], 0);
Assert::same(Co::stats()['coroutine_peak_num'], 0);
$first = go(function () {
    Assert::same(Co::stats()['coroutine_num'], 1);
    Assert::same(Co::stats()['coroutine_peak_num'], 1);
    Co::yield();
    Assert::same(Co::stats()['coroutine_num'], 2);
    Assert::same(Co::stats()['coroutine_peak_num'], 2);
});
$second = go(function () {
    Assert::same(Co::stats()['coroutine_num'], 2);
    Assert::same(Co::stats()['coroutine_peak_num'], 2);
    Co::yield();
    Assert::same(Co::stats()['coroutine_num'], 1);
    Assert::same(Co::stats()['coroutine_peak_num'], 2);
});
Assert::same(Co::stats()['coroutine_num'], 2);
Assert::same(Co::stats()['coroutine_peak_num'], 2);
// Resume explicitly: equal timer deadlines do not guarantee which coroutine finishes first.
Assert::true(Co::resume($first));
Assert::true(Co::resume($second));
Assert::same(Co::stats()['coroutine_num'], 0);
Assert::same(Co::stats()['coroutine_peak_num'], 2);
?>
--EXPECT--
