--TEST--
swoole_server: SIGTERM wakes the heartbeat thread during shutdown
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
use Swoole\Timer;

$server = new Server('127.0.0.1', 0, SWOOLE_PROCESS);
$server->set([
    'worker_num' => 1,
    'reactor_num' => 1,
    'heartbeat_check_interval' => 15,
]);
$server->on('Receive', static function () {});
$server->on('Start', static function () {
    // Allow the heartbeat thread to enter its periodic wait.
    Timer::after(200, static function () {
        Assert::true(Process::kill(getmypid(), SIGTERM));
    });
});
$start = null;
$server->on('BeforeShutdown', static function () use (&$start) {
    $start = hrtime(true);
});
$server->on('Shutdown', static function () use (&$start) {
    Assert::lessThan((hrtime(true) - $start) / 1e9, 5);
    echo "DONE\n";
});
$server->start();
?>
--EXPECT--
DONE
