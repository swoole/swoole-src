--TEST--
swoole_process: kill() and waitPid() reject pids outside the pid_t range instead of truncating them
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Process;

// Signal 0 only checks that the target exists. 2^32 + getmypid() used to wrap to our own pid and succeed.
$wrapped = (1 << 32) + getmypid();
Assert::true(Process::kill(getmypid(), 0));
foreach ([$wrapped, PHP_INT_MAX, PHP_INT_MIN] as $pid) {
    Assert::false(@Process::kill($pid, 0));
    Assert::same(swoole_last_error(), SWOOLE_ERROR_PHP_FATAL_ERROR);
}
foreach ([-1, PHP_INT_MAX] as $signal) {
    Assert::false(@Process::kill(getmypid(), $signal));
    Assert::same(swoole_last_error(), SWOOLE_ERROR_PHP_FATAL_ERROR);
}

Swoole\Coroutine\run(function () use ($wrapped) {
    foreach ([$wrapped, PHP_INT_MAX, PHP_INT_MIN] as $pid) {
        Assert::false(@Swoole\Coroutine\System::waitPid($pid, 0.01));
        Assert::same(swoole_last_error(), SWOOLE_ERROR_PHP_FATAL_ERROR);
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
