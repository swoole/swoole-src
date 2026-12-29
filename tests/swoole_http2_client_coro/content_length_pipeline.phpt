--TEST--
swoole_http2_client_coro: reject excess DATA before END_STREAM, decompression and pipeline delivery
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/api/http2_response_peer.php';

use SwooleTest\Assert;
use SwooleTest\Http2ResponsePeer;

Assert::setThrowException(true);
Swoole\Coroutine\run(function () {
    foreach (['read', 'recv'] as $read) {
        $peer = new Http2ResponsePeer;
        try {
            $bad = $peer->request('GET', $read === 'recv');
            $good = $peer->request();
            $peer->headers($bad, 200, [['content-length', '5']], false);
            $peer->send(SWOOLE_HTTP2_TYPE_DATA, 0, $bad, '12');
            $response = $peer->client->$read(2);
            Assert::same([$response->data, $response->pipeline], ['12', true]);

            // Extra DATA can already be in flight when the first excess frame causes a reset.
            // Discarded frames still consume connection credit, but never receive stream credit.
            $frames = http2_test_frame(SWOOLE_HTTP2_TYPE_DATA, 0, $bad, '3456');
            for ($i = 0; $i < 3; $i++) {
                $frames .= http2_test_frame(SWOOLE_HTTP2_TYPE_DATA, 0, $bad, str_repeat('x', 16384));
            }
            $peer->sendFrames($frames);
            $response = $peer->client->$read(2);
            Assert::same([$response->streamId, $response->statusCode, $response->errCode],
                [$bad, SWOOLE_HTTP_CLIENT_ESTATUS_SERVER_RESET, SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR]);
            Assert::same((string) $response->data, '');
            $peer->assertReset($bad);

            $peer->headers($good, 200, [['content-length', '2']], false);
            $peer->send(SWOOLE_HTTP2_TYPE_DATA, 1, $good, 'OK');
            $response = $peer->client->recv(2);
            Assert::same([$response->streamId, $response->statusCode, $response->data], [$good, 200, 'OK']);

            // An overrun must be rejected before an invalid gzip payload can close the connection.
            $bad = $peer->request();
            $peer->headers($bad, 200, [['content-length', '1'], ['content-encoding', 'gzip']], false);
            $peer->send(SWOOLE_HTTP2_TYPE_DATA, 0, $bad, 'not gzip');
            $response = $peer->client->recv(2);
            Assert::same([$response->statusCode, $response->errCode],
                [SWOOLE_HTTP_CLIENT_ESTATUS_SERVER_RESET, SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR]);
            $peer->assertReset($bad);
        } finally {
            $peer->close();
        }
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
