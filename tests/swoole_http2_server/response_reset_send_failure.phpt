--TEST--
swoole_http2_server: a reset outside a coroutine that can't be sent at once leaves the response writable
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

$pm = new ProcessManager();
$pm->parentFunc = function () use ($pm) {
    try {
        $peer = new Http2FlowPeer($pm->getFreePort(), 65535, false, 4096);
        $peer->request(1, '/full-buffer');
        Assert::true($pm->wait());
        // Stream 1's HEADERS are now waiting for output buffer space
        $peer->request(3, '/pending-headers');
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
$pm->childFunc = function () use ($pm) {
    http2_flow_server($pm, SWOOLE_BASE, function ($request, $response, $server) use ($pm) {
        if ($request->server['request_uri'] === '/full-buffer') {
            http2_test_fill_send_buffer($server, $request->fd);
        }
        // A synchronous callback can't wait for output buffer space or for another response's HEADERS
        Assert::false($response->reset());
        Assert::true($response->isWritable());
        Assert::true($response->end('OK'));
        $pm->wakeup();
    }, false, [
        'enable_coroutine' => false,
        'send_yield' => true,
        'socket_buffer_size' => 16384,
        'kernel_socket_send_buffer_size' => 4096,
    ]);
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
