--TEST--
swoole_pdo_pgsql: a COPY whose row iterator throws before the first row is ended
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

Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_ALL);

Co\run(function () {
    $pdo = pdo_pgsql_test_inc::create();
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
    $pdo->exec('CREATE TEMPORARY TABLE copy_iterator (v text)');

    $rows = (function () {
        throw new RuntimeException('no rows');
        yield 'lost';
    })();

    try {
        $pdo->pgsqlCopyFromArray('copy_iterator', $rows);
    } catch (RuntimeException $e) {
        echo $e->getMessage(), PHP_EOL;
    }

    var_dump($pdo->pgsqlCopyFromArray('copy_iterator', ['new1']));
    var_dump($pdo->query('SELECT v FROM copy_iterator')->fetchAll(PDO::FETCH_COLUMN));
});
?>
--EXPECT--
no rows
bool(true)
array(1) {
  [0]=>
  string(4) "new1"
}
