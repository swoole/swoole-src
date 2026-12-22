--TEST--
swoole_http2_client_coro: an invalid :status resets only the affected stream
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/api/http2_response_peer.php';

use SwooleTest\Assert;
use SwooleTest\Http2ResponsePeer;

Assert::setThrowException(true);
Swoole\Coroutine\run(function () {
    $peer = new Http2ResponsePeer;
    try {
        $other = $peer->request();
        foreach (['1000', '20', 'abc', ''] as $status) {
            // Literal :status with indexed name 8, both whole and split across CONTINUATION.
            $block = "\x08" . chr(strlen($status)) . $status;
            foreach ([0, 1] as $split) {
                $id = $peer->request();
                $peer->block($id, $block, true, $split);
                $response = $peer->client->recv(2);
                Assert::same([$response->streamId, $response->statusCode, $response->errCode],
                    [$id, SWOOLE_HTTP_CLIENT_ESTATUS_SERVER_RESET, SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR],
                    "status '{$status}', split $split");
                $peer->assertReset($id);
            }
        }
        $peer->headers($other, 200);
        $response = $peer->client->recv(2);
        Assert::same([$response->streamId, $response->statusCode], [$other, 200]);
    } finally {
        $peer->close();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
