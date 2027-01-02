--TEST--
swoole_pdo_pgsql: abandoned and drained lazy queries release their results for the next lazy query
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

Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
Co\run(static function (): void {
    $pdo = pdo_pgsql_test_inc::create();
    $lazy = [PDO::ATTR_PREFETCH => 0];
    foreach ([PDO::ATTR_EMULATE_PREPARES, PDO::PGSQL_ATTR_DISABLE_PREPARES] as $mode) {
        $options = $lazy + [$mode => true];
        $stmt = $pdo->prepare("VALUES ('a'), ('b')", $options);
        $stmt->execute();
        unset($stmt);

        $stmt = $pdo->prepare("VALUES ('c'), ('d')", $options);
        $stmt->execute();
        Assert::same($stmt->fetchAll(PDO::FETCH_COLUMN), ['c', 'd']);

        $stmt = $pdo->prepare("VALUES ('e'), ('f')", $options);
        $stmt->execute();
        Assert::same($stmt->fetchAll(PDO::FETCH_COLUMN), ['e', 'f']);
    }

    // A new lazy query takes over the connection while the first row is still unread.
    $first = $pdo->prepare("VALUES ('old'), ('stale')", $lazy);
    $first->execute();
    $next = $pdo->prepare("VALUES ('new'), ('last')", $lazy);
    $next->execute();
    Assert::same($first->fetchAll(), []);
    Assert::same($next->fetchAll(PDO::FETCH_COLUMN), ['new', 'last']);
    echo "DONE\n";
});
?>
--EXPECT--
DONE
