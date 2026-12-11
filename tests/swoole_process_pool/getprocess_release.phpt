--TEST--
swoole_process_pool: a Process returned by getProcess() can be released inside the worker
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc';
if (function_exists('posix_getpid') == false) {
    die("SKIP, no posix extension.");
}
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$starts = new Swoole\Atomic(0);
$pool = new Swoole\Process\Pool(1);
$pool->on('workerStart', function (Swoole\Process\Pool $pool, int $workerId) use ($starts) {
    if ($starts->add(1) > 1) {
        // The first worker died while releasing the Process object.
        echo "WORKER RESTARTED\n";
        $pool->shutdown();
        return;
    }
    for ($i = 0; $i < 3; $i++) {
        $process = $pool->getProcess();
        Assert::same($process->pid, posix_getpid());
        // Drop both references so the Process object is freed while the pool is still running.
        $pool->workers = [];
        unset($process);
    }
    echo "RELEASED\n";
    $pool->shutdown();
});

$pool->start();
?>
--EXPECT--
RELEASED
