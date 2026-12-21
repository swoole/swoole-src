--TEST--
swoole_server: invalid task_tmpdir leaves the previous settings unchanged
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Assert::setThrowException(true);
$root = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'sw-task-tmpdir-' . getmypid();
$validDirectory = $root . DIRECTORY_SEPARATOR . 'valid';
$regularFile = $root . DIRECTORY_SEPARATOR . 'file';
$tooLong = $root . DIRECTORY_SEPARATOR . str_repeat('x', 256 - strlen($root));
try {
    $server = new Swoole\Server('127.0.0.1', 0, SWOOLE_BASE);
    Assert::true($server->set([
        'worker_num' => 1,
        'task_tmpdir' => $validDirectory,
        'log_level' => SWOOLE_LOG_NONE,
    ]));
    Assert::true(is_dir($validDirectory));
    Assert::same(file_put_contents($regularFile, 'x'), 1);
    $settings = $server->setting;
    foreach (['', 'relative', $regularFile, $root . "\0extra", $tooLong] as $path) {
        Assert::false($server->set(['worker_num' => 2, 'task_tmpdir' => $path]));
        Assert::same($server->setting, $settings);
    }
    Assert::false(is_dir($tooLong));
    Assert::true($server->set(['task_tmpdir' => $validDirectory]));
} finally {
    @unlink($regularFile);
    @rmdir($tooLong);
    @rmdir($validDirectory);
    @rmdir($root);
}
echo "DONE\n";
?>
--EXPECT--
DONE
