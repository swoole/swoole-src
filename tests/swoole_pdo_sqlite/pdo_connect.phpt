--TEST--
swoole_pdo_sqlite: PDO::connect() returns Pdo\Sqlite
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_sqlite.inc';
skip_if_php_version_lower_than('8.4');
skip_if_constant_not_defined('SWOOLE_HOOK_PDO_SQLITE');
PdoSqliteTest::skip();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$connection = PDO::connect(SQLITE_DSN);

Assert::true($connection instanceof Pdo\Sqlite);
Assert::true(method_exists($connection, 'createFunction'));

$connection->exec('CREATE TABLE test (data BLOB)');
$connection->exec("INSERT INTO test VALUES ('swoole')");
$stream = $connection->openBlob('test', 'data', 1);
Assert::same(stream_get_contents($stream), 'swoole');
fclose($stream);

Assert::throws(fn() => $connection->createFunction('twice', fn($value) => $value * 2), PDOException::class);
Assert::throws(fn() => $connection->createAggregate('total', fn() => null, fn() => null), PDOException::class);
Assert::throws(fn() => $connection->createCollation('reverse', fn($a, $b) => strcmp($b, $a)), PDOException::class);
if (PHP_VERSION_ID >= 80500) {
    Assert::throws(fn() => $connection->setAuthorizer(fn() => Pdo\Sqlite::OK), PDOException::class);
}

echo "DONE\n";
?>
--EXPECT--
DONE
