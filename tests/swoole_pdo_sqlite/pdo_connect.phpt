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

$filename = __DIR__ . '/pdo_connect_blob_lifetime.db';
$fdDirectory = is_dir('/proc/self/fd') ? '/proc/self/fd' : (is_dir('/dev/fd') ? '/dev/fd' : null);
$baseline = $fdDirectory !== null ? count(scandir($fdDirectory)) : null;

$connection = PDO::connect($fdDirectory !== null ? 'sqlite:' . $filename : SQLITE_DSN);

Assert::true($connection instanceof Pdo\Sqlite);
Assert::true(method_exists($connection, 'createFunction'));

if (method_exists($connection, 'loadExtension')) {
    Assert::throws(fn () => $connection->loadExtension(__FILE__), PDOException::class);
}

$connection->exec('CREATE TABLE test (data BLOB)');
$connection->exec("INSERT INTO test VALUES ('swoole')");
$stream = $connection->openBlob('test', 'data', 1);
unset($connection);

Assert::same(fseek($stream, PHP_INT_MIN, SEEK_END), -1);
Assert::true(rewind($stream));
Assert::same(stream_get_contents($stream), 'swoole');
fclose($stream);

if ($fdDirectory !== null) {
    Assert::same(count(scandir($fdDirectory)), $baseline);
}

echo "DONE\n";
?>
--CLEAN--
<?php
$filename = __DIR__ . '/pdo_connect_blob_lifetime.db';
if (file_exists($filename)) {
    unlink($filename);
}
?>
--EXPECT--
DONE
