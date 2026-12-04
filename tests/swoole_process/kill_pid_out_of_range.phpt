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
Assert::false(@Process::kill($wrapped, 0));
Assert::false(@Process::kill(PHP_INT_MAX, 0));
Assert::false(@Process::kill(PHP_INT_MIN, 0));
Assert::false(@Process::kill(getmypid(), -1));
Assert::false(@Process::kill(getmypid(), PHP_INT_MAX));

Swoole\Coroutine\run(function () use ($wrapped) {
    Assert::false(@Swoole\Coroutine\System::waitPid($wrapped, 0.01));
    Assert::false(@Swoole\Coroutine\System::waitPid(PHP_INT_MAX, 0.01));
});
echo "DONE\n";
?>
--EXPECT--
DONE
