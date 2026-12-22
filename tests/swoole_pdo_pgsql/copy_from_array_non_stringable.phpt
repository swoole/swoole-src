--TEST--
swoole_pdo_pgsql: a COPY row that fails to convert to a string leaves errorInfo clean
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
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
$pdo->exec('CREATE TEMPORARY TABLE copy_non_stringable (v text)');

try {
    $pdo->pgsqlCopyFromArray('copy_non_stringable', [new stdClass()]);
} catch (Error $e) {
    echo $e->getMessage(), PHP_EOL;
}

var_dump($pdo->errorInfo()[0]);
?>
--EXPECT--
Object of class stdClass could not be converted to string
string(5) "00000"
