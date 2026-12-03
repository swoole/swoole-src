--TEST--
swoole_process_pool: a worker crashing right after start is restarted with a delay
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$file = tempnam(sys_get_temp_dir(), 'swoole_pool_crash');
file_put_contents($file, '');

$pool = new Swoole\Process\Pool(1);
$pool->set(['enable_coroutine' => false]);
$pool->on('WorkerStart', function (Swoole\Process\Pool $pool, int $workerId) use ($file) {
    file_put_contents($file, '1', FILE_APPEND);
    exit(1);
});
$pool->on('WorkerStop', function () {});

$ppid = getmypid();
$killer = new Swoole\Process(function () use ($ppid) {
    usleep(2500000);
    Swoole\Process::kill($ppid, SIGTERM);
});
$killer->start();

$pool->start();
$starts = strlen(file_get_contents($file));
unlink($file);
// Without the delay a crash loop forks hundreds of workers in the same time.
var_dump($starts >= 2 && $starts <= 5);
?>
--EXPECT--
bool(true)
