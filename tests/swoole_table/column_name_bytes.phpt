--TEST--
swoole_table: column lookup uses the full byte sequence across reads and updates
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Table;

$table = new Table(64);
$a = str_repeat('long-column-', 6) . "\0a";
$b = str_repeat('long-column-', 6) . "\0b";
foreach (['id', $a, $b] as $name) {
    Assert::true($table->column($name, Table::TYPE_INT));
}
Assert::true($table->create());
Assert::true($table->set('row', ['id' => 1, $a => 2, $b => 3]));
Assert::same($table->get('row', $a), 2);
Assert::same($table->incr('row', $a, 5), 7);
Assert::same($table->decr('row', $b, 1), 2);
Assert::true($table->cmpset('row', [$a => 7, $b => 2], [$b => 4]));
Assert::same($table->get('row'), ['id' => 1, $a => 7, $b => 4]);
Assert::false($table->get('row', substr($b, 0, -1)));
Assert::same($table->getdel('row', $b), 4);
?>
--EXPECT--
