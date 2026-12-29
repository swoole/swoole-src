--TEST--
swoole_pdo_sqlite: Pdo\Sqlite::openBlob() yields to other coroutines while waiting on locks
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

use Swoole\Coroutine;
use function Swoole\Coroutine\go;
use function Swoole\Coroutine\run;

$filename = __DIR__ . '/pdo_sqlite_blob_coroutine.db';
@unlink($filename);

Co::set(['hook_flags' => SWOOLE_HOOK_PDO_SQLITE]);

run(function () use ($filename) {
    $locker = PDO::connect('sqlite:' . $filename);
    Assert::same($locker->query('PRAGMA journal_mode = DELETE')->fetchColumn(), 'delete');
    $locker->exec('CREATE TABLE test (id INTEGER PRIMARY KEY, data BLOB)');
    $locker->exec("INSERT INTO test (id, data) VALUES (1, 'abc')");

    $writer = PDO::connect('sqlite:' . $filename, null, null, [PDO::ATTR_TIMEOUT => 2]);

    // 1. Writable openBlob() yields while waiting on another connection's BEGIN IMMEDIATE.
    $locker->exec('BEGIN IMMEDIATE');
    $writerCid = go(function () use ($writer) {
        $stream = $writer->openBlob('test', 'data', 1, 'main', Pdo\Sqlite::OPEN_READWRITE);
        Assert::true(is_resource($stream));
        Assert::same(fwrite($stream, 'xyz'), 3);
        Assert::true(rewind($stream));
        Assert::same(fread($stream, 3), 'xyz');
        Assert::true(fclose($stream));
    });
    $locker->exec('COMMIT');
    Coroutine::join([$writerCid]);
    Assert::same($locker->query('SELECT data FROM test WHERE id = 1')->fetchColumn(), 'xyz');

    // 2. Closing a writable blob yields while waiting on another connection's read transaction.
    $locker->exec('BEGIN');
    Assert::same($locker->query('SELECT data FROM test WHERE id = 1')->fetchColumn(), 'xyz');

    $stream = $writer->openBlob('test', 'data', 1, 'main', Pdo\Sqlite::OPEN_READWRITE);
    Assert::true(is_resource($stream));
    Assert::same(fwrite($stream, '123'), 3);

    $closerCid = go(function () use ($stream) {
        Assert::true(fclose($stream));
    });
    $locker->exec('COMMIT');
    Coroutine::join([$closerCid]);
    Assert::same($locker->query('SELECT data FROM test WHERE id = 1')->fetchColumn(), '123');
});

echo "DONE\n";
?>
--CLEAN--
<?php
$filename = __DIR__ . '/pdo_sqlite_blob_coroutine.db';
if (file_exists($filename)) {
    unlink($filename);
}
?>
--EXPECT--
DONE
