--TEST--
swoole_pdo_pgsql: lazy fetching after a failed query and an empty result (GH-25838, GH-21683)
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
skip_if_php_version_lower_than('8.5');
?>
--CREDITS--
Yun Dou (GH-25838)
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';

Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
Co\run(static function (): void {
    $pdo = pdo_pgsql_test_inc::create();
    Assert::throws(fn () => $pdo->query('SELECT 1 / 0'), PDOException::class);
    Assert::same($pdo->errorCode(), '22012');
    $pdo->setAttribute(PDO::ATTR_PREFETCH, 0);
    Assert::eq($pdo->query('SELECT 43')->fetchColumn(), 43);

    $sql = 'SELECT 1 WHERE FALSE';
    $stmt = $pdo->query($sql);
    Assert::false($stmt->fetch());
    $stmt = $pdo->prepare($sql);
    $stmt->execute();
    Assert::same($stmt->fetchAll(), []);
    Assert::eq($pdo->query('SELECT 1')->fetchColumn(), 1);
    echo "DONE\n";
});
?>
--EXPECT--
DONE
