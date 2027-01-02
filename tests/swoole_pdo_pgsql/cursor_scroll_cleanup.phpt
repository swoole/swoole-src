--TEST--
swoole_pdo_pgsql: destroying a missing scrollable cursor leaves the transaction usable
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
    foreach (['undeclared', 'rollback', 'discard'] as $case) {
        $stmt = $pdo->prepare('SELECT 1', $options);
        if ($case === 'rollback') {
            $pdo->beginTransaction();
            $stmt->execute();
            $pdo->rollBack();
        } elseif ($case === 'discard') {
            $stmt->execute();
            $pdo->exec('DISCARD ALL');
        }

        $pdo->beginTransaction();
        unset($stmt);
        Assert::eq($pdo->query('SELECT 2')->fetchColumn(), 2, $case);
        $pdo->rollBack();
    }
    echo "DONE\n";
});
?>
--EXPECT--
DONE
