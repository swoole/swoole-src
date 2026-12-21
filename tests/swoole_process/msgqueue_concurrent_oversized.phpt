--TEST--
swoole_process: concurrent consumers preserve valid messages after oversized messages
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Process;

Co::set(['log_level' => SWOOLE_LOG_ERROR]);

function drainQueue(Process $process): array
{
    $received = [];
    while ($process->statQueue()['queue_num'] > 0) {
        $data = $process->pop(4);
        if ($data !== false) {
            $received[] = $data;
        }
    }
    return $received;
}

$process = new Process(function (Process $process) {
    $process->write('ready');
    $process->write(json_encode(drainQueue($process)));
});
Assert::true($process->useQueue(0, SWOOLE_MSGQUEUE_BALANCE | Process::IPC_NOWAIT));
try {
    $expected = [];
    for ($i = 0; $i < 16; $i++) {
        $expected[] = $data = sprintf('%04d', $i);
        Assert::true($process->push('oversized'));
        Assert::true($process->push($data));
    }
    $process->start();
    Assert::same($process->read(), 'ready');
    $received = array_merge(drainQueue($process), json_decode($process->read(), true));
    Process::wait();
    sort($received);
    Assert::same($received, $expected);
} finally {
    $process->freeQueue();
}
?>
--EXPECT--
