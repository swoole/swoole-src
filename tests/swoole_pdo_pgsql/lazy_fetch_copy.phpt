--TEST--
swoole_pdo_pgsql: a lazy query can follow an unfinished COPY IN or COPY OUT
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
    $pdo->setAttribute(PDO::ATTR_PREFETCH, 0);
    $pdo->exec('CREATE TEMPORARY TABLE lazy_fetch_copy (id int)');

    foreach (['COPY (SELECT 1) TO STDOUT', 'COPY lazy_fetch_copy FROM STDIN'] as $sql) {
        $copy = $pdo->prepare($sql);
        Assert::throws(fn () => $copy->execute(), PDOException::class);

        // Keep the COPY statement alive so the next execute() has to finish the transfer.
        $stmt = $pdo->prepare("VALUES ('a'), ('b')");
        $stmt->execute();
        Assert::same($stmt->fetchAll(PDO::FETCH_COLUMN), ['a', 'b']);
    }
    echo "DONE\n";
});
?>
--EXPECT--
DONE
