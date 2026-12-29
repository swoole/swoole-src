--TEST--
swoole_timer: info distinguishes an uninitialized timer from an unknown ID
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
echo (new ReflectionMethod(Swoole\Timer::class, 'info'))->getReturnType(), "\n";
echo (new ReflectionFunction('swoole_timer_info'))->getReturnType(), "\n";
var_dump(Swoole\Timer::info(1));
var_dump(swoole_timer_info(1));
$id = Swoole\Timer::after(1000, static function () {});
var_dump(Swoole\Timer::info($id + 1));
var_dump(is_array(swoole_timer_info($id)));
Swoole\Timer::clear($id);
Swoole\Event::wait();
?>
--EXPECT--
array|false|null
array|false|null
bool(false)
bool(false)
NULL
bool(true)
