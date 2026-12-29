--TEST--
swoole_http2_server: close after GOAWAY when the last stream sends a file or resets
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

$file = tempnam(sys_get_temp_dir(), 'swoole-h2-drain-');
file_put_contents($file, 'file');
$staticPath = '/' . basename($file);
try {
    foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
        $pm = new ProcessManager();
        $pm->parentFunc = function () use ($pm, $mode, $staticPath) {
            try {
                $paths = ['/sendfile', '/peer-reset', '/server-reset'];
                if ($mode !== 'coroutine') {
                    $paths[] = $staticPath;
                }
                foreach ($paths as $path) {
                    $peer = new Http2FlowPeer($pm->getFreePort());
                    // Keep stream 1 open until the response that initiated GOAWAY has finished.
                    $peer->request(1, $path, false);
                    $peer->request(3, '/drain');
                    do {
                        $frame = $peer->read();
                    } while ($frame['type'] !== SWOOLE_HTTP2_TYPE_GOAWAY);
                    $peer->bytes(3, 1);
                    Assert::true(isset($peer->ended[3]));
                    $peer->barrier();

                    if ($path === '/peer-reset') {
                        $peer->send(SWOOLE_HTTP2_TYPE_RST_STREAM, 0, 1, pack('N', SWOOLE_HTTP2_ERROR_CANCEL));
                    } elseif ($path === '/server-reset') {
                        // The coroutine reader must flush the reset before closing the socket.
                        $peer->update(1, 0);
                        $frame = $peer->read();
                        Assert::same($frame['type'], SWOOLE_HTTP2_TYPE_RST_STREAM);
                        Assert::same($frame['streamId'], 1);
                        Assert::same(unpack('N', $frame['payload'])[1], SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR);
                    } else {
                        $peer->send(SWOOLE_HTTP2_TYPE_DATA, 1, 1);
                        $peer->bytes(1, 4);
                        Assert::same($peer->bodies[1], 'file');
                        Assert::true(isset($peer->ended[1]));
                    }
                    $peer->closed();
                    $peer->close();
                }
            } finally {
                $pm->kill();
            }
        };
        $pm->childFunc = function () use ($pm, $mode, $file, $staticPath) {
            $settings = $mode === 'coroutine' ? [] : [
                'enable_static_handler' => true,
                'document_root' => dirname($file),
                'static_handler_locations' => [$staticPath],
            ];
            http2_flow_server($pm, $mode, function ($request, $response) use ($file) {
                if ($request->server['request_uri'] === '/drain') {
                    Assert::true($response->goaway());
                    Assert::true($response->end('D'));
                    return;
                }
                Assert::same($request->server['request_uri'], '/sendfile');
                Assert::true($response->sendfile($file));
            }, false, $settings);
        };
        $pm->childFirst();
        $pm->run();
    }
} finally {
    unlink($file);
}
echo "DONE\n";
?>
--EXPECT--
DONE
