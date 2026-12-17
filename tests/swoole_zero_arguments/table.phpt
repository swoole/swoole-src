--TEST--
swoole_table: shared memory methods reject extra arguments before accessing native state
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
if (!class_exists(Swoole\Table::class)) die('skip requires Swoole Table');
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use SwooleTest\Assert;
use function SwooleTest\rejectExtraArguments;

$atomic = new Swoole\Atomic(42);
rejectExtraArguments($atomic, ['get']);
Assert::same($atomic->get(), 42);
rejectExtraArguments(new Swoole\Atomic\Long(), ['get']);
rejectExtraArguments(new Swoole\Lock(), ['unlock']);
rejectExtraArguments(new Swoole\Table(64), [
    'create', 'destroy', 'getMemorySize', 'getSize', 'stats', 'rewind', 'valid', 'current', 'key', 'next',
]);

echo "DONE\n";
?>
--EXPECT--
DONE
