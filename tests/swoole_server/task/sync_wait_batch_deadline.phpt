--TEST--
swoole_server/task: synchronous batch results share one timeout and later waits have their own budget
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Server;

Co::set(['socket_read_timeout' => 1.0]);
$server = new Server('127.0.0.1', 0, SWOOLE_BASE);
$server->set([
    'worker_num' => 1,
    'task_worker_num' => 1,
    'enable_coroutine' => false,
    'log_file' => '/dev/null',
]);
$server->on('Receive', function () {});
$server->on('Task', function (Server $server, int $id, int $source, int $delay) {
    usleep($delay);
    return $delay;
});
$server->on('Finish', function () {});
$server->on('WorkerStart', function (Server $server) {
    if ($server->taskworker) {
        return;
    }
    try {
        Assert::same($server->taskwait(0, 5), 0);
        // One task worker runs these sequentially. Each fits on its own, but the pair exceeds 500 ms.
        $results = $server->taskWaitMulti(['first' => 350000, 'second' => 350000], 0.5);
        Assert::same(swoole_last_error(), SWOOLE_ERROR_TASK_TIMEOUT);
        Assert::same($results, ['first' => 350000, 'second' => false]);
        Assert::same($server->taskwait(0, 5), 0);

        foreach ([0, -1] as $timeout) {
            Assert::same($server->taskWaitMulti([100000], 0.02), [false]);
            // The worker may still be finishing the previous task. Allow for scheduling delays.
            Assert::same($server->taskWaitMulti([0], $timeout), [0]);
            Assert::same(swoole_last_error(), 0);
        }
        // Zero uses the configured read timeout, while a negative value waits without a deadline.
        Assert::same($server->taskWaitMulti([1500000], 0), [false]);
        Assert::same($server->taskWaitMulti([1500000], -1), [1500000]);
        echo "DONE\n";
    } finally {
        $server->shutdown();
    }
});
$server->start();
?>
--EXPECT--
DONE
