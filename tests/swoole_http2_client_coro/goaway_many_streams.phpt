--TEST--
swoole_http2_client_coro: GOAWAY refuses each outstanding stream above the limit exactly once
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
        $client = $peer->client;
        $first = $peer->request();
        $last = $peer->request();
        $refused = [];
        for ($i = 0; $i < 64; ++$i) {
            $refused[$peer->request()] = true;
        }
        Assert::same($client->stats('active_stream_num'), 66);
        $peer->send(SWOOLE_HTTP2_TYPE_GOAWAY, 0, 0, pack('NN', $last, SWOOLE_HTTP2_ERROR_NO_ERROR));

        // Multiple refusals from the same frame can be delivered in any order.
        while ($refused) {
            $response = $client->recv(2);
            Assert::same($response->errCode, SWOOLE_HTTP2_ERROR_REFUSED_STREAM);
            Assert::true(isset($refused[$response->streamId]));
            unset($refused[$response->streamId]);
        }
        Assert::same($client->stats('active_stream_num'), 2);
        foreach ([$last, $first] as $id) {
            $peer->headers($id, 200);
            $response = $client->recv(2);
            Assert::same([$response->streamId, $response->statusCode], [$id, 200]);
        }
        Assert::false($client->connected);
    } finally {
        $peer->close();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
