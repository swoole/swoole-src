--TEST--
swoole_coroutine: IDs with identical low 32 bits must not refer to the same coroutine
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip('64-bit integers are required', PHP_INT_SIZE < 8);
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine as Co;

Co\run(static function () {
    $cid = Co::create(static function () {
        Assert::true(Co::yield());
    });
    $other = $cid + (1 << 32);
    Assert::false(Co::exists($other));
    Assert::false(Co::getPcid($other));
    Assert::same(Co::getContext($other), null);
    Assert::same(Co::getElapsed($other), -1);
    Assert::false(Co::getStackUsage($other));
    Assert::false(Co::getBackTrace($other));
    Assert::false(Co::join([$other], 0.01));
    Assert::same(swoole_last_error(), SWOOLE_ERROR_INVALID_PARAMS);
    Assert::false(Co::cancel($other));
    Assert::false(@Co::resume($other));

    Assert::same(Co::getPcid($cid), Co::getCid());
    Assert::true(Co::resume($cid));
    Assert::false(Co::exists($cid));
});
echo "DONE\n";
?>
--EXPECT--
DONE
