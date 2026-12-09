--TEST--
swoole_process_pool: sysv msgqueue [2]
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Process\Pool;

const MSGQ_KEY = 0;

$pool = new Pool(2, SWOOLE_IPC_MSGQUEUE, MSGQ_KEY);

$pool->on('workerStart', function (Pool $pool, int $workerId) {
    // Both workers must stay alive until the manager processes shutdown and signals them.
    $timer = Swoole\Timer::tick(1000, static function () {});
    Swoole\Process::signal(SIGTERM, static function () use ($timer) {
        Swoole\Timer::clear($timer);
        Swoole\Event::exit();
    });
    if ($workerId == 0) {
        echo "worker start\n";
        Assert::true($pool->getProcess()->push('hello world' . PHP_EOL));
    } else {
        echo $pool->getProcess()->pop();
        $pool->shutdown();
    }
    Swoole\Event::wait();
});

$pool->on('workerStop', function (Pool $pool, int $workerId) {
    if ($workerId == 1) {
        echo "worker stop\n";
    }
});

$pool->start();
?>
--EXPECT--
worker start
hello world
worker stop
