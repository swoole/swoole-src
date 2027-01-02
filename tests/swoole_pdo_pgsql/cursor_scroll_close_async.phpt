--TEST--
swoole_pdo_pgsql: closing a scrollable cursor yields while waiting for PostgreSQL
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
skip_if_php_version_lower_than('8.4');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';

Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
Co\run(static function (): void {
    $pdo = pdo_pgsql_test_inc::create();
    $stmt = $pdo->prepare('SELECT 1', [PDO::ATTR_CURSOR => PDO::CURSOR_SCROLL]);
    $stmt->execute();

    $closed = new Swoole\Coroutine\Channel(1);
    go(static function () use (&$stmt, $closed): void {
        $stmt = null;
        $closed->push(true);
    });

    // go() returns at the first yield. A synchronous close would already have pushed.
    Assert::true($closed->isEmpty());
    Assert::true($closed->pop(5));
    Assert::eq($pdo->query('SELECT 2')->fetchColumn(), 2);
    echo "DONE\n";
});
?>
--EXPECT--
DONE
