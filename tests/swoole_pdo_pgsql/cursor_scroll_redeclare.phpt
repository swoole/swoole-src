--TEST--
swoole_pdo_pgsql: redeclare a scrollable cursor after rollback and track failed CLOSE and DECLARE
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
    $options = [PDO::ATTR_CURSOR => PDO::CURSOR_SCROLL];
    $stmt = $pdo->prepare('SELECT CAST(:v AS int)', $options);
    $pdo->beginTransaction();
    $stmt->execute(['v' => 1]);
    $pdo->rollBack();

    // The old cursor disappeared with the transaction.
    $pdo->beginTransaction();
    $stmt->execute(['v' => 2]);
    Assert::eq($stmt->fetchColumn(), 2);
    $pdo->commit();

    // CLOSE succeeded, but the new DECLARE failed.
    Assert::throws(fn () => $stmt->execute(['v' => 'invalid']), PDOException::class);
    Assert::same($stmt->errorCode(), '22P02');
    $pdo->beginTransaction();
    unset($stmt);
    Assert::eq($pdo->query('SELECT 3')->fetchColumn(), 3);
    $pdo->rollBack();

    // A failed CLOSE in an aborted transaction can leave the held cursor open.
    $stmt = $pdo->prepare('SELECT 4', $options);
    $stmt->execute();
    $pdo->beginTransaction();
    Assert::throws(fn () => $pdo->exec('SELECT 1 / 0'), PDOException::class);
    Assert::same($pdo->errorCode(), '22012');
    Assert::throws(fn () => $stmt->execute(), PDOException::class);
    Assert::same($stmt->errorCode(), '25P02');
    $pdo->rollBack();
    unset($stmt);
    $sql = "SELECT count(*) FROM pg_cursors WHERE name LIKE 'pdo\_crsr\_%'";
    Assert::same((string) $pdo->query($sql)->fetchColumn(), '0');
    echo "DONE\n";
});
?>
--EXPECT--
DONE
