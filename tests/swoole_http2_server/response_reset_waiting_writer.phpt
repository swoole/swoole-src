--TEST--
swoole_http2_server: reset a response stream while its writer waits
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

use Swoole\Coroutine;
use Swoole\Event;

foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager();
    $pm->parentFunc = function () use ($pm, $mode) {
        try {
            // A write waiting for window credit returns when another coroutine resets its stream
            $peer = new Http2FlowPeer($pm->getFreePort(), 0);
            $peer->request(1, '/window');
            do {
                $frame = $peer->read();
                Assert::notSame($frame['type'], SWOOLE_HTTP2_TYPE_DATA);
            } while ($frame['type'] !== SWOOLE_HTTP2_TYPE_RST_STREAM);
            Assert::same($frame['payload'], pack('N', SWOOLE_HTTP2_ERROR_INTERNAL_ERROR));
            Assert::true($pm->wait());
            $peer->barrier();
            $peer->close();

            if ($mode !== SWOOLE_BASE) {
                return;
            }

            // Keep the output queue blocked until the server has closed the socket.
            $peer = new Http2FlowPeer($pm->getFreePort(), 65535, false, 4096);
            $peer->request(1, '/cancel-reset');
            Assert::true($pm->wait());
            $peer->close();

            // A reset that waits twice for output buffer space is sent once the client reads
            $peer = new Http2FlowPeer($pm->getFreePort(), 0, false, 4096);
            $peer->request(1, '/full-buffer');
            Assert::true($pm->wait());
            do {
                $frame = $peer->read();
                Assert::notSame($frame['type'], SWOOLE_HTTP2_TYPE_GOAWAY);
            } while ($frame['type'] !== SWOOLE_HTTP2_TYPE_RST_STREAM);
            Assert::same($frame['payload'], pack('N', SWOOLE_HTTP2_ERROR_INTERNAL_ERROR));
            $peer->barrier();
            $peer->close();

            // After GOAWAY, two queued resets both send RST_STREAM before the connection closes
            $peer = new Http2FlowPeer($pm->getFreePort(), 65535, false, 4096);
            $peer->sendBytes(http2_test_request_headers(1, '/goaway-a') . http2_test_request_headers(3, '/goaway-b'));
            Assert::true($pm->wait());
            $resets = [];
            $sawGoaway = false;
            while (($frame = @http2_test_read_frame($peer->socket)) !== false) {
                if ($frame['type'] === SWOOLE_HTTP2_TYPE_GOAWAY) {
                    $sawGoaway = true;
                } elseif ($frame['type'] === SWOOLE_HTTP2_TYPE_RST_STREAM) {
                    $resets[$frame['streamId']] = unpack('N', $frame['payload'])[1];
                }
            }
            Assert::false(stream_get_meta_data($peer->socket)['timed_out']);
            Assert::true(feof($peer->socket));
            Assert::true($sawGoaway);
            Assert::same($resets, [
                1 => SWOOLE_HTTP2_ERROR_CANCEL,
                3 => SWOOLE_HTTP2_ERROR_INTERNAL_ERROR,
            ]);
            $peer->close();
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = function () use ($pm, $mode) {
        $goawayFirst = null;
        http2_flow_server($pm, $mode, function ($request, $response, $server = null) use ($pm, &$goawayFirst) {
            switch ($request->server['request_uri']) {
                case '/window':
                    Event::defer(fn () => go(fn () => Assert::true($response->reset())));
                    Assert::false($response->write('NEVER'));
                    $pm->wakeup();
                    break;
                case '/cancel-reset':
                    http2_test_fill_send_buffer($server, $request->fd);
                    $closed = $server->stats()['close_count'];
                    $cid = go(fn () => Assert::false($response->reset()));
                    Assert::false($response->isWritable());
                    Assert::true(Coroutine::cancel($cid));
                    // BASE closes synchronously. A graceful close would still be queued behind the filler.
                    Assert::same($server->stats()['close_count'], $closed + 1);
                    $pm->wakeup();
                    break;
                case '/full-buffer':
                    Event::defer(function () use ($server, $request, $response) {
                        http2_test_fill_send_buffer($server, $request->fd);
                        // Queued ahead of the reset, these sends fill the output buffer again when senders resume,
                        // so the reset waits a second time
                        $frames = str_repeat(http2_test_frame(15, 0, 0, str_repeat('S', 16384)), 8);
                        go(function () use ($server, $request, $frames) {
                            Assert::true($server->send($request->fd, $frames));
                            Assert::true($server->send($request->fd, $frames));
                        });
                        go(fn () => Assert::true($response->reset()));
                    });
                    Assert::false($response->write('NEVER'));
                    $pm->wakeup();
                    break;
                case '/goaway-a':
                    $goawayFirst = $response;
                    break;
                case '/goaway-b':
                    $first = $goawayFirst;
                    $goawayFirst = null;
                    Assert::true($first->goaway());
                    http2_test_fill_send_buffer($server, $request->fd);
                    go(fn () => Assert::true($first->reset(SWOOLE_HTTP2_ERROR_CANCEL)));
                    go(fn () => Assert::true($response->reset(SWOOLE_HTTP2_ERROR_INTERNAL_ERROR)));
                    Event::defer(fn () => $pm->wakeup());
                    break;
            }
        }, false, $mode === 'coroutine' ? [] : [
            'send_yield' => true,
            'socket_buffer_size' => 64 * 1024,
            'kernel_socket_send_buffer_size' => 4096,
        ]);
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
