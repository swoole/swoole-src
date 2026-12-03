--TEST--
swoole_process_pool: reload
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$pm = new ProcessManager;
Assert::setThrowException(true);
[$startedReader, $startedWriter] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_DGRAM, 0);
stream_set_timeout($startedReader, 5);

function readWorkerPids($reader): array
{
    $pids = [];
    for ($i = 0; $i < 2; ++$i) {
        $started = fread($reader, 8);
        Assert::same(strlen($started), 8);
        $worker = unpack('Nid/Npid', $started);
        Assert::false(isset($pids[$worker['id']]));
        $pids[$worker['id']] = $worker['pid'];
    }
    ksort($pids);
    Assert::same(array_keys($pids), [0, 1]);
    return $pids;
}

$pm->parentFunc = function ($pid) use ($pm, $startedReader) {
    $workerPids = readWorkerPids($startedReader);
    for ($i = 0; $i < 5; $i++) {
        $previousPids = $workerPids;
        // A replacement can report readiness before its manager retires the previous reload task.
        // Requests in that window are intentionally ignored; wait for an accepted reload to start.
        $deadline = microtime(true) + 5;
        do {
            Assert::true(Swoole\Process::kill($pid, SIGUSR1));
            $read = [$startedReader];
            $write = $except = null;
            $ready = stream_select($read, $write, $except, 0, 10000);
            Assert::notSame($ready, false);
        } while ($ready === 0 && microtime(true) < $deadline);
        Assert::same($ready, 1);
        $workerPids = readWorkerPids($startedReader);
        Assert::true(Swoole\Process::kill($pid, 0));
        foreach ($workerPids as $workerId => $workerPid) {
            Assert::greaterThan($workerPid, 0);
            Assert::notSame($workerPid, $previousPids[$workerId]);
        }
    }
    $pm->kill();
};

$pm->childFunc = function () use ($pm, $startedWriter) {
    Co::set(['log_level' => SWOOLE_LOG_ERROR]);

    $pool = new Swoole\Process\Pool(2);
    $pool->on('Start', fn () => $pm->wakeup());

    $pool->on('workerStart', function (Swoole\Process\Pool $pool, int $workerId) use ($startedWriter) {
        // Install shutdown handling before telling the parent that this worker is ready for reload.
        $timer = Swoole\Timer::tick(60000, static function () {});
        Swoole\Process::signal(SIGTERM, function () use ($timer) {
            Swoole\Timer::clear($timer);
            Swoole\Event::exit();
        });
        // Datagram writes keep each worker's identity intact without coalescing startup notifications.
        Assert::same(fwrite($startedWriter, pack('N2', $workerId, getmypid())), 8);
        Swoole\Event::wait();
    });

    $pool->start();
};

$pm->childFirst();
$pm->run();
fclose($startedReader);
fclose($startedWriter);

?>
--EXPECT--
