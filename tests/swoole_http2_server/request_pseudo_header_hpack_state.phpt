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
            // Insert x-dynamic into the dynamic table (index 62), then send an invalid pseudo-header.
            $invalid = http2_trailer_headers('/', 'GET')
                . http2_trailer_field('x-dynamic', 'retained', true)
                . http2_trailer_field(':path', '/dup');
            http2_trailer_send($socket, 1, 5, 1, $invalid);
            Assert::same(http2_trailer_response($socket, 1), ['reset' => SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR]);

            // A later request on the same connection still resolves index 62 to the retained field.
            http2_trailer_send($socket, 1, 5, 3, http2_trailer_headers('/', 'GET') . "\xbe");
            Assert::same(http2_trailer_response($socket, 3)['body'], 'retained');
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