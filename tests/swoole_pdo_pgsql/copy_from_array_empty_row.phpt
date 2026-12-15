--TEST--
swoole_pdo_pgsql: pgsqlCopyFromArray() accepts an empty row
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';

$pdo = pdo_pgsql_test_inc::create();
$pdo->exec('CREATE TEMPORARY TABLE copy_empty_row (v text)');

// An empty row sends nothing, first in the array or after another row.
var_dump(@$pdo->pgsqlCopyFromArray('copy_empty_row', ['']));
var_dump(@$pdo->pgsqlCopyFromArray('copy_empty_row', ['a', '', 'b']));
var_dump($pdo->query('SELECT v FROM copy_empty_row ORDER BY v')->fetchAll(PDO::FETCH_COLUMN));
?>
--EXPECT--
bool(true)
bool(true)
array(2) {
  [0]=>
  string(1) "a"
  [1]=>
  string(1) "b"
}
