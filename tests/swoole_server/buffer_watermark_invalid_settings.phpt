--TEST--
swoole_server: invalid output watermarks are rejected before workers start, including additional ports
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$cases = [
    ['buffer_high_watermark' => 1025],
    ['buffer_high_watermark' => 512, 'buffer_low_watermark' => 512],
    ['buffer_high_watermark' => 512, 'buffer_low_watermark' => 2048],
    // The default high watermark is resolved after all socket settings have been applied.
    ['buffer_high_watermark' => 0, 'buffer_low_watermark' => 819],
];
foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    foreach ($cases as $index => $settings) {
        $process = new Swoole\Process(function () use ($mode, $settings, $index) {
            $server = new Swoole\Server('127.0.0.1', 0, $mode);
            $server->set(['worker_num' => 1, 'log_file' => '/dev/null', 'socket_buffer_size' => 1024]);
            $port = $index % 2 ? $server->listen('127.0.0.1', 0, SWOOLE_SOCK_TCP) : $server->ports[0];
            Assert::true($port->set(['socket_buffer_size' => 1024] + $settings));
            $server->on('Receive', function () {});
            // Keep a broken validation path bounded instead of leaving a server running in the test.
            $server->on('Start', fn ($server) => $server->shutdown());
            $server->on('WorkerStart', function () {
                Assert::true(false, 'invalid watermarks must be rejected before worker startup');
            });
            try {
                $server->start();
                Assert::true(false, 'invalid watermarks must throw');
            } catch (Swoole\Exception $exception) {
                Assert::same($exception->getCode(), SWOOLE_ERROR_INVALID_PARAMS);
                Assert::contains($exception->getMessage(), 'buffer watermarks must satisfy');
            }
        }, false, SOCK_DGRAM);
        $pid = $process->start();
        Assert::assert($pid > 0);
        $status = Swoole\Process::wait();
        Assert::same($status['pid'], $pid);
        Assert::same($status['code'], 0);
        Assert::same($status['signal'], 0);
    }
}
echo "DONE\n";
?>
--EXPECT--
DONE
