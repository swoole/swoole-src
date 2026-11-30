--TEST--
swoole_server: BufferFull rearms after draining without a BufferEmpty callback
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

const PAYLOAD_SIZE = 8 * 1024 * 1024;

foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    $fulls          = new Swoole\Atomic();
    $pm             = new ProcessManager();
    $pm->parentFunc = function () use ($pm, $fulls) {
        $client = new Swoole\Client(SWOOLE_SOCK_TCP);
        Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 5));
        for ($round = 1; $round <= 3; $round++) {
            Assert::same($client->send('next'), 4);
            // Keep the peer idle until the server has actually crossed the high watermark.
            Assert::true($pm->wait());
            Assert::same($fulls->get(), $round);
            $remaining = PAYLOAD_SIZE;
            while ($remaining > 0) {
                $data = $client->recv(min(65536, $remaining));
                Assert::assert(is_string($data) && $data !== '');
                $remaining -= strlen($data);
            }
            Assert::same($remaining, 0);
        }
        $client->close();
        $pm->kill();
    };
    $pm->childFunc = function () use ($pm, $mode, $fulls) {
        $server = new Swoole\Server('127.0.0.1', $pm->getFreePort(), $mode);
        $server->set([
            'worker_num'                     => 1,
            'send_yield'                     => false,
            'socket_buffer_size'             => 16 * 1024 * 1024,
            'buffer_output_size'             => 16 * 1024 * 1024,
            'kernel_socket_send_buffer_size' => 65536,
            'buffer_high_watermark'          => 32768,
            'log_file'                       => '/dev/null',
        ]);
        $server->on('WorkerStart', fn () => $pm->wakeup());
        $server->on('Receive', function ($server, $fd) {
            Assert::true($server->send($fd, str_repeat('x', PAYLOAD_SIZE)));
        });
        $server->on('BufferFull', function () use ($pm, $fulls) {
            $fulls->add();
            $pm->wakeup();
        });
        $server->start();
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
