--TEST--
swoole_pdo_pgsql: draining an active PHP 8.5 lazy query yields to other coroutines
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

Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);

Coroutine\run(function () {
    $pdo = pdo_pgsql_test_inc::create();
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_PREFETCH, 0);

    $stmt = $pdo->prepare(
        "SELECT i, repeat('x', 32768), pg_sleep(CASE WHEN i < 5 THEN 0 ELSE 0.35 END) " .
        'FROM generate_series(1, 5) AS g(i)'
    );
    Assert::true($stmt->execute());
    $firstRow = $stmt->fetch(PDO::FETCH_NUM);
    Assert::same((int) $firstRow[0], 1);

    $events = [];
    $sleeperElapsed = null;
    $start = microtime(true);

    Coroutine::create(function () use (&$events, &$sleeperElapsed, $start) {
        Coroutine::sleep(0.02);
        $sleeperElapsed = microtime(true) - $start;
        $events[] = 'sleeper';
    });

    Assert::same($pdo->exec('SELECT 1'), 0);
    $events[] = 'exec';

    Assert::same($events, ['sleeper', 'exec']);
    Assert::lessThan($sleeperElapsed, 0.2);
    Assert::same((int) $pdo->query('SELECT 42')->fetchColumn(), 42);

    // Destroying a borrowed prepared running_stmt while lazy takeover yields in the drain must not UAF or leak it.
    $slowSql = "SELECT i, repeat('x', 32768), pg_sleep(CASE WHEN i < 5 THEN 0 ELSE 0.25 END) " .
        'FROM generate_series(1, 5) AS g(i)';
    $first = $pdo->prepare($slowSql);
    Assert::true($first->execute());
    $firstRow = $first->fetch(PDO::FETCH_NUM);
    Assert::same((int) $firstRow[0], 1);

    $released = false;
    Coroutine::create(function () use (&$first, &$released) {
        Coroutine::sleep(0.02);
        $first = null;
        $released = true;
    });

    $second = $pdo->prepare('SELECT 99');
    Assert::true($second->execute());
    Assert::true($released);
    Assert::same((int) $second->fetchColumn(), 99);

    $check = $pdo->prepare('SELECT COUNT(*) FROM pg_prepared_statements WHERE statement = ?');
    Assert::true($check->execute([$slowSql]));
    Assert::same((int) $check->fetchColumn(), 0);
});

echo "DONE\n";
?>
--EXPECT--
DONE
