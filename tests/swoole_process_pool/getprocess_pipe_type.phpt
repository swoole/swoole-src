--TEST--
swoole_process_pool: getProcess() exports the worker pipe as a datagram socket
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

// Pool pipes are SOCK_DGRAM; with coroutines enabled the exported socket used to be typed as a stream.
foreach ([true, false] as $enable_coroutine) {
    $pool = new Swoole\Process\Pool(1, SWOOLE_IPC_UNIXSOCK, 0, $enable_coroutine);
    $pool->on('workerStart', function (Swoole\Process\Pool $pool, int $workerId) {
        $socket = $pool->getProcess($workerId)->exportSocket();
        Assert::same($socket->type, SOCK_DGRAM);
        $pool->shutdown();
    });
    $pool->start();
}
echo "DONE\n";
?>
--EXPECT--
DONE
