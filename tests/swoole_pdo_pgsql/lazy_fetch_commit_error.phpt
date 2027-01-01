--TEST--
swoole_pdo_pgsql: commit reports late SQL errors from an active PHP 8.5 lazy query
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

use Swoole\Coroutine;
use Swoole\Runtime;

function run_commit_error_checks(): void
{
    $lazyErrorSql = "SELECT i, repeat('x', 32768), 1 / (2 - i) FROM generate_series(1, 2) AS g(i)";

    // Exception mode: commit() must report the late 22012 error and leave recovery intact.
    $pdo = pdo_pgsql_test_inc::create();
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_PREFETCH, 0);
    $pdo->exec('CREATE TEMPORARY TABLE lazy_fetch_commit_err (i int)');

    Assert::true($pdo->beginTransaction());
    Assert::same($pdo->exec('INSERT INTO lazy_fetch_commit_err VALUES (1)'), 1);

    $stmt = $pdo->prepare($lazyErrorSql);
    Assert::true($stmt->execute());
    $firstRow = $stmt->fetch(PDO::FETCH_NUM);
    Assert::same((int) $firstRow[0], 1);

    $code = null;
    try {
        $pdo->commit();
        Assert::true(false, 'commit() succeeded after a late lazy query error');
    } catch (PDOException $e) {
        $code = $e->getCode();
    }
    Assert::same($code, '22012');
    Assert::true($pdo->inTransaction());
    Assert::true($pdo->rollBack());
    Assert::false($pdo->inTransaction());
    Assert::same((int) $pdo->query('SELECT COUNT(*) FROM lazy_fetch_commit_err')->fetchColumn(), 0);

    // Subsequent transaction on the same connection succeeds.
    Assert::true($pdo->beginTransaction());
    Assert::same($pdo->exec('INSERT INTO lazy_fetch_commit_err VALUES (2)'), 1);
    Assert::true($pdo->commit());
    Assert::same((int) $pdo->query('SELECT COUNT(*) FROM lazy_fetch_commit_err')->fetchColumn(), 1);

    // Silent mode: commit() returns false with SQLSTATE 22012 and allows rollBack() recovery.
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
    Assert::true($pdo->beginTransaction());
    Assert::same($pdo->exec('INSERT INTO lazy_fetch_commit_err VALUES (3)'), 1);

    $stmt = $pdo->prepare($lazyErrorSql);
    Assert::true($stmt->execute());
    $firstRow = $stmt->fetch(PDO::FETCH_NUM);
    Assert::same((int) $firstRow[0], 1);

    Assert::false($pdo->commit());
    Assert::same($pdo->errorCode(), '22012');
    Assert::true($pdo->inTransaction());
    Assert::true($pdo->rollBack());
    Assert::false($pdo->inTransaction());
    Assert::same((int) $pdo->query('SELECT COUNT(*) FROM lazy_fetch_commit_err')->fetchColumn(), 1);

    // Direct rollBack() while a failing lazy query is active must still succeed.
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    Assert::true($pdo->beginTransaction());
    Assert::same($pdo->exec('INSERT INTO lazy_fetch_commit_err VALUES (4)'), 1);

    $stmt = $pdo->prepare($lazyErrorSql);
    Assert::true($stmt->execute());
    $firstRow = $stmt->fetch(PDO::FETCH_NUM);
    Assert::same((int) $firstRow[0], 1);

    Assert::true($pdo->rollBack());
    Assert::false($pdo->inTransaction());
    Assert::same((int) $pdo->query('SELECT COUNT(*) FROM lazy_fetch_commit_err')->fetchColumn(), 1);

    // The first SQLSTATE also survives when the server closes the connection after sending it.
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
    Assert::true($pdo->beginTransaction());
    $stmt = $pdo->prepare(
        'SELECT i, CASE WHEN i = 2 THEN pg_terminate_backend(pg_backend_pid()) END, ' .
        'pg_sleep(CASE WHEN i = 2 THEN 1 ELSE 0 END) FROM generate_series(1, 2) AS g(i)'
    );
    Assert::true($stmt->execute());
    Assert::false($pdo->commit());
    Assert::same($pdo->errorCode(), '57P01');
}

run_commit_error_checks();
Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
Coroutine\run('run_commit_error_checks');

echo "DONE\n";
?>
--EXPECT--
DONE
