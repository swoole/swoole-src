--TEST--
swoole_server: a daemon removes the Unix socket bound before daemonization
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Process;
use Swoole\Server;

$path = '/tmp/swoole-daemon-' . getmypid() . '.sock';
$process = new Process(function (Process $process) use ($path) {
    $server = new Server($path, 0, SWOOLE_BASE, SWOOLE_SOCK_UNIX_STREAM);
    $server->set(['daemonize' => true, 'worker_num' => 1, 'log_file' => '/dev/null']);
    $server->on('Receive', static function () {});
    $server->on('WorkerStart', static function (Server $server) {
        Swoole\Timer::after(10, static function () use ($server) {
            $server->shutdown();
        });
    });
    $server->start();
    $process->write('stopped');
});
$pid = $process->start();
Assert::same(Process::wait()['pid'], $pid);
$process->setTimeout(5);
Assert::same($process->read(), 'stopped');
Assert::false(file_exists($path));
@unlink($path);
echo "DONE\n";
?>
--EXPECT--
DONE
