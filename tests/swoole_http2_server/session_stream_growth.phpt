--TEST--
swoole_http2_server: interleaved resets, disconnects and new sessions preserve active streams
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_request_trailer.php';

Assert::setThrowException(true);
foreach ([SWOOLE_BASE, 'coroutine'] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm) {
        $clients = [];
        try {
            for ($i = 0; $i < 20; ++$i) {
                $socket = http2_trailer_connect($pm->getFreePort());
                $clients[$i] = $socket;
                // Keep the first request open while registering more streams and sessions.
                for ($id = 1; $id <= 65; $id += 2) {
                    http2_trailer_send($socket, 1, 4, $id, http2_trailer_headers("/$i/$id"));
                }
                for ($id = 3; $id <= 65; $id += 4) {
                    http2_trailer_send($socket, 3, 0, $id, pack('N', SWOOLE_HTTP2_ERROR_CANCEL));
                }
                http2_trailer_send($socket, 0, 1, 65, 'ready');
                Assert::same(http2_trailer_response($socket, 65)['body'], "/$i/65:ready");
            }
            // Disconnect with unfinished streams, then open fresh connections with the same stream IDs.
            for ($i = 0; $i < 20; $i += 2) {
                fclose($clients[$i]);
                unset($clients[$i]);
            }
            for ($i = 0; $i < 20; $i += 2) {
                $clients[$i] = http2_trailer_connect($pm->getFreePort());
                http2_trailer_send($clients[$i], 1, 4, 1, http2_trailer_headers("/new/$i"));
            }
            foreach ($clients as $i => $socket) {
                http2_trailer_send($socket, 0, 1, 1, 'done');
                $path = $i % 2 ? "/$i/1" : "/new/$i";
                Assert::same(http2_trailer_response($socket, 1)['body'], "$path:done");
            }
        } finally {
            foreach ($clients as $socket) {
                fclose($socket);
            }
            $pm->kill();
        }
    };
    $pm->childFunc = function () use ($pm, $mode) {
        http2_trailer_server($pm, $mode, static function ($request, $response) {
            $response->end($request->server['request_uri'] . ':' . $request->rawContent());
        }, ['open_http2_protocol' => true, 'http2_max_concurrent_streams' => 64]);
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
