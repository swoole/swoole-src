--TEST--
swoole_coroutine: kernel coroutine returns false before activation and null on success
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
echo (new ReflectionFunction('swoole_test_kernel_coroutine'))->getReturnType(), "\n";
var_dump(swoole_test_kernel_coroutine(1, 0.001));
Swoole\Coroutine\run(static function () {
    var_dump(swoole_test_kernel_coroutine(1, 0.001));
});
?>
--EXPECT--
?false
bool(false)
NULL
