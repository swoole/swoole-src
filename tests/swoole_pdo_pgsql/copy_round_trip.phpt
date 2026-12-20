--TEST--
swoole_pdo_pgsql: COPY returns to the caller
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';

function copy_round_trip(): void
{
    $pdo = pdo_pgsql_test_inc::create();
    $pdo->exec('CREATE TEMPORARY TABLE copy_test (id integer, name text)');
    Assert::true($pdo->pgsqlCopyFromArray('copy_test', ["1\tswoole", "2\tcopy"]));
    Assert::same($pdo->pgsqlCopyToArray('copy_test'), ["1\tswoole\n", "2\tcopy\n"]);
}

copy_round_trip();
Co\run('copy_round_trip');

echo "Done\n";
?>
--EXPECT--
Done
