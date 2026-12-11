--TEST--
swoole_pdo_pgsql: a scrollable cursor is unaffected by lazy fetching
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
skip_if_php_version_lower_than('8.5');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';

$pdo = pdo_pgsql_test_inc::create();
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

$sql = "SELECT * FROM generate_series(1, 3)";
$scrollable = [PDO::ATTR_CURSOR => PDO::CURSOR_SCROLL];

$stmt = $pdo->prepare($sql, $scrollable + [PDO::ATTR_PREFETCH => 0]);
$stmt->execute();
echo 'lazy on the statement: ', implode(',', $stmt->fetchAll(PDO::FETCH_COLUMN)), PHP_EOL;

$pdo->setAttribute(PDO::ATTR_PREFETCH, 0);
$stmt = $pdo->prepare($sql, $scrollable);
$stmt->execute();
echo 'lazy on the connection: ', implode(',', $stmt->fetchAll(PDO::FETCH_COLUMN)), PHP_EOL;
?>
--EXPECT--
lazy on the statement: 1,2,3
lazy on the connection: 1,2,3
