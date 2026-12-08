--TEST--
swoole_server: get_all_unix_sockets survives task pools without unix socket pipes
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

// task_ipc_mode 2 (msgqueue) and 3 (preemptive msgqueue) create task workers without pipe objects;
// listing their sockets used to dereference a null pipe and kill the master.
foreach ([2, 3] as $ipc_mode) {
    ini_set('swoole.enable_library', '0');
    $server = new Swoole\Server('127.0.0.1', get_constant_port(__FILE__), SWOOLE_PROCESS);
    $server->set([
        'worker_num' => 1,
        'task_worker_num' => 1,
        'task_ipc_mode' => $ipc_mode,
        'admin_server' => 'unused',
        'log_file' => '/dev/null',
    ]);
    $server->on('Task', static function () {});
    $server->on('Receive', static function () {});
    $server->on('Start', static function ($server) {
        foreach ([SWOOLE_SERVER_COMMAND_MASTER, SWOOLE_SERVER_COMMAND_EVENT_WORKER] as $target) {
            $result = $server->command('get_all_unix_sockets', 0, $target, ['type' => 'task']);
            Assert::isArray($result);
            Assert::same($result['code'], 0);
            Assert::same($result['data'], []);
            $result = $server->command('get_all_unix_sockets', 0, $target, ['type' => 'event']);
            Assert::same($result['code'], 0);
            Assert::notEmpty($result['data']);
        }
        $server->shutdown();
    });
    $server->start();
}
echo "DONE\n";
?>
--EXPECT--
DONE
