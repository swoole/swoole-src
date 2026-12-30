--TEST--
swoole_pdo_pgsql: repeated COPY failures preserve SQLSTATE and allow subsequent COPY operations
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';

function copy_error_recovery(): void
{
    $pdo = pdo_pgsql_test_inc::create();
    $pdo->exec('CREATE TEMPORARY TABLE copy_error_test (
        id integer CONSTRAINT copy_error_pk PRIMARY KEY CONSTRAINT copy_error_positive CHECK (id > 0)
    )');
    $pdo->exec('INSERT INTO copy_error_test VALUES (1)');
    $cases = [
        ['1', '23505', 'copy_error_pk'],
        ['-1', '23514', 'copy_error_positive'],
    ];
    $file = tempnam(sys_get_temp_dir(), 'swoole-copy-');
    try {
        foreach ([PDO::ERRMODE_EXCEPTION, PDO::ERRMODE_SILENT] as $mode) {
            $pdo->setAttribute(PDO::ATTR_ERRMODE, $mode);
            for ($round = 0; $round < 5; $round++) {
                foreach ($cases as [$id, $state, $constraint]) {
                    // A valid first row must be rolled back when the second row fails.
                    file_put_contents($file, "2\n$id\n");
                    foreach (['array', 'file'] as $source) {
                        try {
                            $result = $source === 'array'
                                ? $pdo->pgsqlCopyFromArray('copy_error_test', ['2', $id])
                                : $pdo->pgsqlCopyFromFile('copy_error_test', $file);
                            Assert::same($mode, PDO::ERRMODE_SILENT);
                            Assert::false($result);
                        } catch (PDOException $e) {
                            Assert::same($mode, PDO::ERRMODE_EXCEPTION);
                            Assert::same($e->getCode(), $state);
                            Assert::contains($e->getMessage(), $constraint);
                        }
                        Assert::same($pdo->errorCode(), $state);
                        Assert::contains($pdo->errorInfo()[2], $constraint);
                        Assert::eq($pdo->query('SELECT count(*) FROM copy_error_test')->fetchColumn(), 1);
                    }
                }
                Assert::true($pdo->pgsqlCopyFromArray('copy_error_test', ['2']));
                $rows = $pdo->pgsqlCopyToArray('copy_error_test');
                sort($rows);
                Assert::same($rows, ["1\n", "2\n"]);
                Assert::eq($pdo->exec('DELETE FROM copy_error_test WHERE id = 2'), 1);
            }
        }
    } finally {
        unlink($file);
    }
}

Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
copy_error_recovery();
Co\run('copy_error_recovery');
echo "DONE\n";
?>
--EXPECT--
DONE
