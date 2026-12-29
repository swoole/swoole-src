--TEST--
swoole_table: failed inserts into a full collision chain leave statistics unchanged
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Table;

$table = new Table(64);
$table->column('id', Table::TYPE_INT);
$table->create();

// Each step adds 2 * 33 - 2 to the Zend hash, keeping the same bucket.
$key = static fn(int $i) => chr(65 + 2 * $i) . chr(126 - 2 * $i);
$capacity = 1 + $table->stats()['total_slice_num'];
for ($i = 0; $i < $capacity; $i++) {
    Assert::true($table->set($key($i), ['id' => $i]));
}
$full = $table->stats();
Assert::same($full['available_slice_num'], 0);
Assert::same($full['conflict_count'], $capacity - 1);
Assert::same($full['conflict_max_level'], $capacity - 1);

$missing = $key($capacity);
Assert::false(@$table->add($missing, ['id' => 99]));
Assert::same($table->stats(), $full);
Assert::false(@$table->set($missing, ['id' => 99]));
Assert::same($table->stats(), $full);

Assert::true($table->del($key(1)));
Assert::true($table->set($missing, ['id' => 99]));
Assert::same($table->stats()['conflict_count'], $full['conflict_count'] + 1);
echo "DONE\n";
?>
--EXPECT--
DONE
