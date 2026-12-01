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
        $sent           = new Swoole\Atomic();
        $pm             = new ProcessManager();
        $pm->parentFunc = function () use ($pm, $fulls, $empties, $withEmpty, $sent) {
            $client = new Swoole\Client(SWOOLE_SOCK_TCP);
            $client->set(['socket_buffer_size' => 65536]);
            Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 5));
            Assert::same($client->send('begin'), 5);
            Assert::true($pm->wait());
            $received = 0;
            do {
                $data = $client->recv();
                Assert::assert(is_string($data));
                $received += strlen($data);
            } while ($data !== '');
            Assert::same($received, $sent->get());
            Assert::greaterThanEq($received, CHUNK_SIZE * CHUNKS);
            Assert::true($pm->wait());
            Assert::greaterThan($fulls->get(), 0);
            if ($withEmpty) {
                Assert::greaterThan($empties->get(), 0);
            }
            $client->close();
            $pm->kill();
        };
        $pm->childFunc = function () use ($pm, $mode, $withEmpty, $fulls, $empties, $sent) {
            $drained = new Swoole\Coroutine\Channel(1);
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
            $server->on('Receive', function ($server, $fd) use ($withEmpty, $drained, $fulls, $sent) {
                $chunk = str_repeat('x', CHUNK_SIZE);
                // Retain the minimum transfer, but allow for larger kernel queues before Full fires.
                for ($i = 0; $i < 256 && ($i < CHUNKS || $fulls->get() === 0); $i++) {
                    Assert::true($server->send($fd, $chunk));
                    $sent->add(CHUNK_SIZE);
                    if ($fulls->get() === 0) {
                        Co::sleep(0.001);
                    }
                }
                Assert::greaterThan($fulls->get(), 0);
                if ($withEmpty) {
                    // Closing immediately can discard a queued BufferEmpty event in PROCESS mode.
                    Assert::true($drained->pop(5));
                }
                Assert::true($server->close($fd));
            });
            $server->on('BufferFull', function () use ($pm, $fulls) {
                if ($fulls->add() === 1) {
                    $pm->wakeup();
                }
            });
            if ($withEmpty) {
                $server->on('BufferEmpty', function () use ($empties, $drained) {
                    if ($empties->add() === 1) {
                        go(fn () => $drained->push(true));
                    }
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
