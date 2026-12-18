--TEST--
swoole: invalid atomic operations leave values unchanged
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
if (!class_exists(Swoole\Atomic::class) && !class_exists(Swoole\Thread\Atomic::class)) die('skip requires atomics');
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use SwooleTest\Assert;

foreach ([Swoole\Atomic::class, Swoole\Thread\Atomic::class] as $class) {
    if (!class_exists($class)) {
        continue;
    }
    $atomic = new $class(42);
    rejectTypes($atomic, ['wait', 'wakeup']);
    $longClass = $class . '\\Long';
    foreach ([$atomic, new $longClass(42)] as $counter) {
        rejectTypes($counter, ['__construct', 'add', 'sub', 'set']);
        rejectTypes($counter, ['cmpset'], [42, []]);
        Assert::same($counter->get(), 42);
    }
}

echo "DONE\n";
?>
--EXPECT--
DONE
