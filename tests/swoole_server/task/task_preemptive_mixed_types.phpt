--TEST--
swoole_server/task: preemptive workers accept a different message type after their first task
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Atomic;
use Swoole\Server;

$started = new Atomic();
$barrier = new Atomic();
$server = new Server('127.0.0.1', 0, SWOOLE_BASE);
$server->set([
    'worker_num' => 1,
    'task_worker_num' => 2,
    'task_ipc_mode' => 3,
    'enable_coroutine' => false,
    'log_file' => '/dev/null',
]);
$server->on('Receive', function () {});
$server->on('Finish', function () {});
$server->on('Task', function (Server $server, int $id, int $src, string $data) use ($started, $barrier) {
    if ($data === 'warmup') {
        // Both workers must receive the same type before either can pick up another task.
        if ($started->add() === 1) {
            $barrier->wait(3);
        } else {
            $barrier->wakeup();
        }
        return;
    }
    return $data;
});
$server->on('WorkerStart', function (Server $server) {
    if ($server->taskworker) {
        return;
    }
    $server->task('warmup', 0);
    $server->task('warmup', 0);
    var_dump($server->taskwait('other', 3, 1));
    $server->shutdown();
});
$server->start();
?>
--EXPECT--
string(5) "other"
