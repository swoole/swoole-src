--TEST--
swoole_server: task worker commands do not change task statistics
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Assert::setThrowException(true);
$server = new Swoole\Server('127.0.0.1', 0, SWOOLE_PROCESS);
$server->set([
    'worker_num' => 1,
    'reactor_num' => 1,
    'task_worker_num' => 1,
    'log_file' => '/dev/null',
]);
$server->addCommand('echo', SWOOLE_SERVER_COMMAND_TASK_WORKER, static fn($server, $message) => $message);
$server->on('Receive', static function () {});
$server->on('Task', static function () {
    Assert::true(false, 'Commands must not invoke onTask');
});
$server->on('Start', static function ($server) {
    try {
        Assert::same($server->stats()['tasking_num'], 0);
        Assert::same($server->stats()['task_count'], 0);
        // Exercise both inline command payloads and the task IPC temporary-file path.
        foreach (['small', str_repeat('large', 20000), 'last'] as $payload) {
            Assert::same($server->command('echo', 0, SWOOLE_SERVER_COMMAND_TASK_WORKER, ['data' => $payload]),
                ['data' => $payload]);
            Assert::same($server->stats()['tasking_num'], 0);
            Assert::same($server->stats()['task_count'], 0);
        }
    } finally {
        $server->shutdown();
    }
});
$server->start();
echo "DONE\n";
?>
--EXPECT--
DONE
