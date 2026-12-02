--TEST--
swoole_coroutine: unserialize options and reference tables remain local while autoload yields
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;

spl_autoload_register(function (string $class): void {
    Assert::same($class, 'UnserializeContextClass');
    Coroutine::yield();
    eval('class UnserializeContextClass {}');
});

Swoole\Coroutine\run(function () {
    $cid = go(function () {
        $value = unserialize('O:23:"UnserializeContextClass":0:{}', [
            'allowed_classes' => ['UnserializeContextClass'],
        ]);
        Assert::same(get_class($value), 'UnserializeContextClass');
    });
    $serialized = 'a:2:{i:0;O:8:"stdClass":0:{}i:1;r:2;}';
    $value = unserialize($serialized);
    Assert::same(get_class($value[0]), 'stdClass');
    Assert::same($value[0], $value[1]);
    Assert::true(Coroutine::resume($cid));
    // Restrictive options from a completed operation must not survive the context switch either.
    $value = unserialize($serialized, ['allowed_classes' => false]);
    Assert::same(get_class($value[0]), '__PHP_Incomplete_Class');
    Assert::same($value[0], $value[1]);
});
echo "DONE\n";
?>
--EXPECT--
DONE
