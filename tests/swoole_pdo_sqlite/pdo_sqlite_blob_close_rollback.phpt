--TEST--
swoole_pdo_sqlite: closing a writable blob warns when SQLite rolls back the commit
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

use function Swoole\Coroutine\run;

$filename = __DIR__ . '/pdo_sqlite_blob_close_rollback.db';
@unlink($filename);

Co::set(['hook_flags' => SWOOLE_HOOK_PDO_SQLITE]);

run(function () use ($filename) {
    $reader = PDO::connect('sqlite:' . $filename);
    Assert::same($reader->query('PRAGMA journal_mode = DELETE')->fetchColumn(), 'delete');
    $reader->exec('CREATE TABLE test (id INTEGER PRIMARY KEY, data BLOB)');
    $reader->exec("INSERT INTO test (id, data) VALUES (1, 'abc')");

    $reader->exec('BEGIN');
    Assert::same($reader->query('SELECT data FROM test WHERE id = 1')->fetchColumn(), 'abc');

    $writer = PDO::connect('sqlite:' . $filename, null, null, [PDO::ATTR_TIMEOUT => 0]);
    $stream = $writer->openBlob('test', 'data', 1, 'main', Pdo\Sqlite::OPEN_READWRITE);
    Assert::true(is_resource($stream));
    Assert::same(fwrite($stream, 'xyz'), 3);
    unset($writer);

    fclose($stream);

    $reader->exec('COMMIT');
    Assert::same($reader->query('SELECT data FROM test WHERE id = 1')->fetchColumn(), 'abc');
});

echo "DONE\n";
?>
--CLEAN--
<?php
$filename = __DIR__ . '/pdo_sqlite_blob_close_rollback.db';
if (file_exists($filename)) {
    unlink($filename);
}
?>
--EXPECTF--
Warning: fclose(): Unable to close blob: SQLite error 5 in %s on line %d
DONE
