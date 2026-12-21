--TEST--
swoole_http2_server: a rejected request keeps the connection's HPACK dynamic table intact
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_request_trailer.php';

foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm) {
        $socket = http2_trailer_connect($pm->getFreePort());
        try {
            foreach (['pseudo', 'value'] as $index => $error) {
                $id = $index * 4 + 1;
                // The dynamic entry is deliberately AFTER the invalid field: decoding must continue.
                $invalid = http2_trailer_headers('/', 'GET')
                    . ($error === 'pseudo' ? http2_trailer_field(':path', '/dup') : http2_trailer_field('x-bad', "a\r\nb"))
                    . http2_trailer_field('x-dynamic', 'retained-' . $index, true);
                http2_trailer_send($socket, 1, 5, $id, $invalid);
                Assert::same(http2_trailer_response($socket, $id), ['reset' => SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR]);

                // Index 62 must resolve even when it was inserted after the stream's semantic error.
                http2_trailer_send($socket, 1, 5, $id + 2, http2_trailer_headers('/', 'GET') . "\xbe");
                Assert::same(http2_trailer_response($socket, $id + 2)['body'], 'retained-' . $index);
            }
        } finally {
            fclose($socket);
        }
        $pm->kill();
    };
    $pm->childFunc = function () use ($pm, $mode) {
        http2_trailer_server($pm, $mode, function ($request, $response) {
            $response->end($request->header['x-dynamic'] ?? 'ok');
        });
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
