--TEST--
swoole_pdo_pgsql: a query from another coroutine does not end a COPY that is still running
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
    $pdo->exec('CREATE TEMPORARY TABLE copy_live (v text)');

    // Converting the second row runs a query on the same connection while the COPY is open.
    $row = new class($pdo) {
        public function __construct(private PDO $pdo) {}

        public function __toString(): string
        {
            Co::join([go(function () {
                var_dump($this->pdo->query('SELECT 1'));
            })]);
            return 'second';
        }
    };

    var_dump(@$pdo->pgsqlCopyFromArray('copy_live', ['first', $row]));
    var_dump($pdo->query('SELECT v FROM copy_live ORDER BY v')->fetchAll(PDO::FETCH_COLUMN));
});
?>
--EXPECT--
bool(false)
bool(true)
array(2) {
  [0]=>
  string(5) "first"
  [1]=>
  string(6) "second"
}
