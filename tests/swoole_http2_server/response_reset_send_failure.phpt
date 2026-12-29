--TEST--
swoole_http2_server: a non-waiting reset that can't be sent at once leaves the response writable
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

use Swoole\Timer;

foreach ([false, true] as $coroutine) {
    $pm = new ProcessManager();
    $pm->parentFunc = function () use ($pm) {
        try {
            $peer = new Http2FlowPeer($pm->getFreePort(), 65535, false, 4096);
            // Queue both requests together so the first output queue cannot drain between handlers
            $peer->sendBytes(http2_test_request_headers(1, '/first') . http2_test_request_headers(3, '/second'));
            Assert::true($pm->wait());
            while (!isset($peer->ended[1], $peer->ended[3])) {
                $type = $peer->read()['type'];
                Assert::notSame($type, SWOOLE_HTTP2_TYPE_RST_STREAM);
                Assert::notSame($type, SWOOLE_HTTP2_TYPE_GOAWAY);
            }
            Assert::same($peer->bodies[1], 'OK');
            Assert::same($peer->bodies[3], 'OK');
            $peer->close();
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = function () use ($pm, $coroutine) {
        $first = null;
        http2_flow_server($pm, SWOOLE_BASE, function ($request, $response, $server) use ($pm, $coroutine, &$first) {
            if (!$coroutine) {
                if ($request->server['request_uri'] === '/first') {
                    http2_test_fill_send_buffer($server, $request->fd);
                }
                // A synchronous callback can't wait for output buffer space or for another response's HEADERS
                Assert::false($response->reset());
                Assert::true($response->isWritable());
                Assert::true($response->end('OK'));
                if ($request->server['request_uri'] === '/second') {
                    $pm->wakeup();
                }
                return;
            }
            if ($request->server['request_uri'] === '/first') {
                $extension = http2_test_frame(15, 0, 0, str_repeat('P', 16384));
                for ($i = 0; $i < 4096 && $server->send($request->fd, $extension); ++$i) {
                }
                Assert::same(swoole_last_error(), SWOOLE_ERROR_OUTPUT_BUFFER_OVERFLOW);
                // With send_yield disabled, a full buffer refuses reset() without closing the connection
                Assert::false($response->reset());
                Assert::same(swoole_last_error(), SWOOLE_ERROR_OUTPUT_BUFFER_OVERFLOW);
                Assert::true($response->isWritable());
                $first = $response;
                return;
            }
            $pm->wakeup();
            Timer::tick(1, function ($timer) use ($server, $request, $response, &$first) {
                $info = $server->getClientInfo($request->fd);
                if ($info === false || ($info['send_queued_bytes'] ?? 0) === 0) {
                    Timer::clear($timer);
                    Assert::isArray($info);
                    $saved = $first;
                    $first = null;
                    Assert::true($saved->end('OK'));
                    Assert::true($response->end('OK'));
                }
            });
        }, false, [
            'enable_coroutine' => $coroutine,
            'send_yield' => !$coroutine,
            'socket_buffer_size' => 16384,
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
