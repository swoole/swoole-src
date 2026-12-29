--TEST--
swoole_pdo_pgsql: a COPY to a file that cannot be written is drained, the connection stays usable
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
if (!file_exists('/dev/full')) {
    skip('no /dev/full');
}
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';

Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_ALL);

Co\run(function () {
    $pdo = pdo_pgsql_test_inc::create();
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
    $pdo->exec('CREATE TEMPORARY TABLE copy_full (v text)');
    $pdo->exec("INSERT INTO copy_full SELECT repeat('x', 1000) FROM generate_series(1, 1000)");

    var_dump(@$pdo->pgsqlCopyToFile('copy_full', '/dev/full'));
    var_dump($pdo->query('SELECT count(*) FROM copy_full')->fetchColumn());
    var_dump(count($pdo->pgsqlCopyToArray('copy_full')));
});
?>
--EXPECT--
bool(false)
int(1000)
int(1000)
