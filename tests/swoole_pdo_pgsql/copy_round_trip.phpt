--TEST--
swoole_pdo_pgsql: COPY handles field lists, delimiters and NULL markers after a failed start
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
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
    Assert::false($pdo->pgsqlCopyToArray('copy_test', '|', 'NA', 'missing_column'));
    Assert::same($pdo->errorCode(), '42703');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    Assert::true($pdo->pgsqlCopyFromArray('copy_test', ["1\tswoole", "2\tcopy"]));
    Assert::same($pdo->pgsqlCopyToArray('copy_test'), ["1\tswoole\n", "2\tcopy\n"]);

    Assert::true($pdo->pgsqlCopyFromArray('copy_test', ['NA|3'], '|', 'NA', 'name,id'));
    Assert::same($pdo->pgsqlCopyToArray('copy_test', ';', 'nil', 'id,name'), ["1;swoole\n", "2;copy\n", "3;nil\n"]);
}

copy_round_trip();
Co\run('copy_round_trip');

echo "Done\n";
?>
--EXPECT--
Done
