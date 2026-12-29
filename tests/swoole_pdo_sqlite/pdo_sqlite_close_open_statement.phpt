--TEST--
swoole_pdo_sqlite: releasing a connection before its statement closes the database
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_constant_not_defined('SWOOLE_HOOK_PDO_SQLITE');
skip_if_win();
skip('FD listing is unavailable', !is_dir('/proc/self/fd') && !is_dir('/dev/fd'));
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Assert::setThrowException(true);
$filename = __DIR__ . '/pdo_sqlite_close_open_statement.db';
$fdDirectory = is_dir('/proc/self/fd') ? '/proc/self/fd' : '/dev/fd';
$baseline = count(scandir($fdDirectory));
for ($i = 0; $i < 4; $i++) {
    $holder = new stdClass();
    $holder->pdo = new PDO('sqlite:' . $filename);
    $holder->statement = $holder->pdo->prepare('SELECT 1');
    $holder->self = $holder;
    unset($holder);
    gc_collect_cycles();
    Assert::same(count(scandir($fdDirectory)), $baseline);
}
echo "DONE\n";
?>
--CLEAN--
<?php
$filename = __DIR__ . '/pdo_sqlite_close_open_statement.db';
if (file_exists($filename)) {
    unlink($filename);
}
?>
--EXPECT--
DONE
