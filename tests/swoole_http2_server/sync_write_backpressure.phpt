--TEST--
swoole_http2_server: synchronous write accepts complete DATA batches or refunds rejected output
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

foreach (defined('SWOOLE_SSL') ? [false, true] : [false] as $tls) {
    $pm             = new ProcessManager();
    $pm->parentFunc = function () use ($pm, $tls) {
        try {
            $peer = new Http2FlowPeer($pm->getFreePort(), 65535, $tls, 4096);
            $peer->request(1, '/batch');
            // Keep the peer from reading until the synchronous callback has finished its entire write.
            Assert::true($pm->wait());
            while (!isset($peer->ended[1])) {
                $peer->read();
            }
            Assert::same($peer->bodies[1], str_repeat('B', 65535));
            $peer->close();

            $peer = new Http2FlowPeer($pm->getFreePort(), 7, $tls, 4096);
            $peer->request(1, '/refund');
            Assert::true($pm->wait());
            while (!isset($peer->ended[1])) {
                $peer->read();
            }
            // The rejected write must leave all six bytes of stream credit available for the retry.
            Assert::same($peer->bodies[1], 'Habcdef');
            $peer->close();
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = function () use ($pm, $tls) {
        $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE,
            SWOOLE_SOCK_TCP | ($tls ? SWOOLE_SSL : 0));
        $server->set([
            'worker_num'                     => 1,
            'log_file'                       => '/dev/null',
            'open_http2_protocol'            => true,
            'http_compression'               => false,
            'enable_coroutine'               => false,
            'send_yield'                     => true,
            'socket_buffer_size'             => 16384,
            'kernel_socket_send_buffer_size' => 4096,
            'ssl_cert_file'                  => SSL_FILE_DIR . '/server.crt',
            'ssl_key_file'                   => SSL_FILE_DIR . '/server.key',
        ]);
        $pending   = null;
        $pendingFd = 0;
        $server->on('WorkerStart', fn () => $pm->wakeup());
        $server->on('BufferEmpty', function ($server, $fd) use (&$pending, &$pendingFd) {
            if ($pending === null || $fd !== $pendingFd) {
                return;
            }
            $response = $pending;
            $pending  = null;
            Assert::same(Swoole\Coroutine::getCid(), -1);
            Assert::true($response->write('abcdef'));
            Assert::true($response->end());
        });
        $server->on('Request', function ($request, $response) use ($pm, $server, &$pending, &$pendingFd) {
            Assert::same(Swoole\Coroutine::getCid(), -1);
            if ($request->server['request_uri'] === '/batch') {
                // Several individually submitted frames would encounter overflow partway through this chunk.
                Assert::true($response->write(str_repeat('B', 65535)));
                Assert::true($response->end());
            } else {
                Assert::true($response->write('H'));
                http2_test_fill_send_buffer($server, $request->fd);
                Assert::false($response->write('abcdef'));
                Assert::same(swoole_last_error(), SWOOLE_ERROR_OUTPUT_SEND_YIELD);
                Assert::true($response->isWritable());
                $pending   = $response;
                $pendingFd = $request->fd;
            }
            Swoole\Event::defer(fn () => $pm->wakeup());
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
