--TEST--
swoole_pdo_pgsql: a COPY retried right after one that failed half way stores only its own rows
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';

Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_ALL);

Co\run(function () {
    $pdo = pdo_pgsql_test_inc::create();
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
    $pdo->exec('CREATE TEMPORARY TABLE copy_retry (v text)');

    try {
        @$pdo->pgsqlCopyFromArray('copy_retry', ['lost', new stdClass()]);
    } catch (Error $e) {
        echo $e->getMessage(), PHP_EOL;
    }
    var_dump($pdo->errorInfo()[0]);

    // No SQL in between: the failed COPY has to be ended by the call that gave it up.
    var_dump(@$pdo->pgsqlCopyFromArray('copy_retry', ['new1', 'new2']));
    var_dump($pdo->query('SELECT v FROM copy_retry ORDER BY v')->fetchAll(PDO::FETCH_COLUMN));
});
?>
--EXPECT--
Object of class stdClass could not be converted to string
string(5) "00000"
bool(true)
array(2) {
  [0]=>
  string(4) "new1"
  [1]=>
  string(4) "new2"
}
