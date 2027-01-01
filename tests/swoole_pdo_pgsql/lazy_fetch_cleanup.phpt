--TEST--
swoole_pdo_pgsql: lazy fetch cleanup, takeover, COPY recovery, and empty results on PHP 8.5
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

function run_lazy_fetch_checks(): void
{
    $pdo = pdo_pgsql_test_inc::create();
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_PREFETCH, 0);

    // Empty lazy SELECT returns false / [] instead of throwing (GH-21683).
    $stmt = $pdo->query('SELECT 1 WHERE false');
    Assert::false($stmt->fetch());
    $stmt = $pdo->prepare('SELECT 1 WHERE false');
    $stmt->execute();
    Assert::same($stmt->fetchAll(), []);
    Assert::same((int) $pdo->query('SELECT 1')->fetchColumn(), 1);

    // Abandoning or draining a non-prepared lazy statement clears running_stmt and frees the connection (GH-23065).
    $disablePrepares = class_exists(Pdo\Pgsql::class)
        ? Pdo\Pgsql::ATTR_DISABLE_PREPARES
        : @PDO::PGSQL_ATTR_DISABLE_PREPARES;
    foreach ([
        [PDO::ATTR_EMULATE_PREPARES => true],
        [$disablePrepares => true],
    ] as $options) {
        $stmt = $pdo->prepare('VALUES (1), (2)', $options);
        $stmt->execute();
        $stmt = null;

        $stmt = $pdo->prepare('VALUES (1), (2)', $options);
        $stmt->execute();
        Assert::same(count($stmt->fetchAll()), 2);

        $stmt = $pdo->prepare('VALUES (1), (2)', $options);
        $stmt->execute();
        Assert::same(count($stmt->fetchAll()), 2);
    }

    // Failed PDO::query() followed by a lazy query does not leave running_stmt dangling (GH-25838).
    $pdoErr = pdo_pgsql_test_inc::create();
    $pdoErr->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $code = null;
    try {
        $pdoErr->query('SELECT 1 / 0');
    } catch (PDOException $e) {
        $code = $e->getCode();
    }
    Assert::same($code, '22012');
    $pdoErr->setAttribute(PDO::ATTR_PREFETCH, 0);
    Assert::same((int) $pdoErr->query('SELECT 43')->fetchColumn(), 43);

    // Lazy takeover does not deliver NULL rows from a freed result (GH-23065).
    $first = $pdo->prepare('VALUES (1), (2)');
    $first->execute();
    $pdo->prepare('VALUES (1), (2)')->execute();
    Assert::same($first->fetchAll(PDO::FETCH_NUM), []);

    // Buffered takeover drains the wire, preserves an unfetched first row, and prevents stealing next lazy rows.
    $pdoBuf = pdo_pgsql_test_inc::create();
    $pdoBuf->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    $first = $pdoBuf->prepare('VALUES (1), (2), (3)', [PDO::ATTR_PREFETCH => 0]);
    $first->execute();
    Assert::same((int) $first->fetch(PDO::FETCH_COLUMN), 1);

    $pdoBuf->prepare('VALUES (99)')->execute();

    $third = $pdoBuf->prepare('VALUES (777), (888)', [PDO::ATTR_PREFETCH => 0]);
    $third->execute();
    Assert::false($first->fetch(PDO::FETCH_NUM));
    Assert::same(array_map('intval', $third->fetchAll(PDO::FETCH_COLUMN)), [777, 888]);

    $pdoBuf->exec('CREATE TEMPORARY SEQUENCE lazy_fetch_seq START 5');
    $firstUnread = $pdoBuf->prepare('VALUES (10), (20)', [PDO::ATTR_PREFETCH => 0]);
    $firstUnread->execute();
    Assert::same($pdoBuf->exec("SELECT nextval('lazy_fetch_seq')"), 0);
    Assert::same((int) $firstUnread->fetch(PDO::FETCH_COLUMN), 10);
    Assert::false($firstUnread->fetch(PDO::FETCH_NUM));

    Assert::true($pdoBuf->beginTransaction());
    $firstTx = $pdoBuf->prepare('VALUES (30), (40)', [PDO::ATTR_PREFETCH => 0]);
    $firstTx->execute();
    Assert::true($pdoBuf->commit());
    Assert::same((int) $firstTx->fetch(PDO::FETCH_COLUMN), 30);
    Assert::false($firstTx->fetch(PDO::FETCH_NUM));

    $firstId = $pdoBuf->prepare('VALUES (50), (60)', [PDO::ATTR_PREFETCH => 0]);
    $firstId->execute();
    Assert::same($pdoBuf->lastInsertId('lazy_fetch_seq'), '5');
    Assert::same((int) $firstId->fetch(PDO::FETCH_COLUMN), 50);
    Assert::false($firstId->fetch(PDO::FETCH_NUM));

    // Cleanup after a failed lazy execute keeps the SQLSTATE the server sent before closing the connection.
    $pdoClosed = pdo_pgsql_test_inc::create();
    $pdoClosed->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
    $pdoClosed->setAttribute(PDO::ATTR_PREFETCH, 0);
    $stmt = $pdoClosed->prepare('SELECT pg_terminate_backend(pg_backend_pid()), pg_sleep(1)');
    Assert::false($stmt->execute());
    Assert::same($stmt->errorCode(), '57P01');

    // Failed lazy COPY IN / COPY OUT cleans up without hanging subsequent lazy queries or COPY helpers.
    $pdoCopy = pdo_pgsql_test_inc::create();
    $pdoCopy->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
    $pdoCopy->setAttribute(PDO::ATTR_PREFETCH, 0);
    $pdoCopy->exec('CREATE TEMPORARY TABLE lazy_fetch_copy (i int)');

    foreach ([
        'COPY (SELECT 1) TO STDOUT',
        'COPY lazy_fetch_copy FROM STDIN',
    ] as $sql) {
        $copy = $pdoCopy->prepare($sql);
        Assert::false($copy->execute());

        Assert::true($pdoCopy->pgsqlCopyFromArray('lazy_fetch_copy', ["42\n"]));
        $rows = $pdoCopy->pgsqlCopyToArray('lazy_fetch_copy');
        Assert::same($rows[count($rows) - 1], "42\n");

        $stmt = $pdoCopy->prepare('VALUES (1), (2)');
        Assert::true($stmt->execute());
        Assert::same(count($stmt->fetchAll()), 2);
    }
}

run_lazy_fetch_checks();
Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
Coroutine\run('run_lazy_fetch_checks');

echo "DONE\n";
?>
--EXPECT--
DONE
