--TEST--
swoole_server: send_yield drains at valid watermark boundaries with and without a user BufferEmpty callback
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

const CHUNK_SIZE = 256 * 1024;
const CHUNKS     = 32;

foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    foreach ([false, true] as $withEmpty) {
        $fulls          = new Swoole\Atomic();
        $empties        = new Swoole\Atomic();
        $pm             = new ProcessManager();
        $pm->parentFunc = function () use ($pm, $fulls, $empties, $withEmpty) {
            $client = new Swoole\Client(SWOOLE_SOCK_TCP);
            Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 5));
            Assert::same($client->send('begin'), 5);
            Assert::true($pm->wait());
            $remaining = CHUNK_SIZE * CHUNKS;
            while ($remaining > 0) {
                $data = $client->recv(min(65536, $remaining));
                Assert::assert(is_string($data) && $data !== '');
                $remaining -= strlen($data);
            }
            Assert::same($client->recv(), '');
            Assert::true($pm->wait());
            Assert::greaterThan($fulls->get(), 0);
            if ($withEmpty) {
                Assert::greaterThan($empties->get(), 0);
            }
            $client->close();
            $pm->kill();
        };
        $pm->childFunc = function () use ($pm, $mode, $withEmpty, $fulls, $empties) {
            $server = new Swoole\Server('127.0.0.1', $pm->getFreePort(), $mode);
            $server->set([
                'worker_num'                     => 1,
                'send_yield'                     => true,
                'send_timeout'                   => 5,
                'socket_buffer_size'             => CHUNK_SIZE,
                'kernel_socket_send_buffer_size' => 65536,
                'buffer_high_watermark'          => CHUNK_SIZE,
                'buffer_low_watermark'           => CHUNK_SIZE - 1,
                'log_file'                       => '/dev/null',
            ]);
            $server->on('WorkerStart', fn () => $pm->wakeup());
            $server->on('Receive', function ($server, $fd) {
                $chunk = str_repeat('x', CHUNK_SIZE);
                for ($i = 0; $i < CHUNKS; $i++) {
                    Assert::true($server->send($fd, $chunk));
                }
                Assert::true($server->close($fd));
            });
            $server->on('BufferFull', function () use ($pm, $fulls) {
                if ($fulls->add() === 1) {
                    $pm->wakeup();
                }
            });
            if ($withEmpty) {
                $server->on('BufferEmpty', function () use ($empties) {
                    $empties->add();
                });
            }
            $server->on('Close', fn () => $pm->wakeup());
            $server->start();
        };
        $pm->childFirst();
        $pm->run();
    }
}
echo "DONE\n";
?>
--EXPECT--
DONE
