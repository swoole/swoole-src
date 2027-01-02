--TEST--
swoole_pdo_pgsql: quote rejects invalid UTF-8 and still escapes valid text
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';

Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
Co\run(static function (): void {
    $pdo = pdo_pgsql_test_inc::create();
    $pdo->exec("SET client_encoding = 'UTF8'");
    Assert::false($pdo->quote("ABC\xff\x30';"));
    Assert::same($pdo->quote("a'b"), "'a''b'");

    // Emulated prepares also need the PDO core fix for GHSA-8xr5-qppj-gvwj.
    $fixed = match (PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION) {
        '8.2' => 80230,
        '8.3' => 80329,
        '8.4' => 80416,
        default => 80501,
    };
    if (PHP_VERSION_ID >= $fixed) {
        $pdo->setAttribute(PDO::ATTR_EMULATE_PREPARES, true);
        $stmt = $pdo->prepare('SELECT CAST(:name AS text)');
        Assert::false($stmt->execute(['name' => "alice\x99"]));
        Assert::true($stmt->execute(['name' => "a'b"]));
        Assert::same($stmt->fetchColumn(), "a'b");
    }
    echo "DONE\n";
});
?>
--EXPECT--
DONE
