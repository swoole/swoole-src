--TEST--
swoole_http2_client_coro: preserve HPACK after invalid response headers and trailers across CONTINUATION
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
    $field = Http2ResponsePeer::field(...);
    $status = $field(':status', '200');
    $cases = [
        ['initial', $status . $field('content-length', 'invalid')],
        ['initial', $status . $field('content-length', '17') . $field('content-length', '5')],
        ['initial', $status . $field(':status', '304')],
        ['initial', $field('x-before', 'status') . $status],
        ['initial', $field(':status', 'abc')],
        ['initial', $field(':status', '101')],
        ['initial', $field(':method', 'GET')],
        ['initial', $field('content-length', '0')],
        ['trailer', $field('content-length', '5')],
        ['trailer', $status . $field('content-length', '5')],
        ['trailer', $field(':unknown', 'value')],
        ['unterminated trailer', $field('x-valid', 'value')],
    ];
    try {
        foreach ($cases as $index => [$phase, $block]) {
            $id = $peer->request();
            if ($phase !== 'initial') {
                $peer->headers($id, 200, [['content-length', '17']], false);
                $peer->send(SWOOLE_HTTP2_TYPE_DATA, 0, $id, 'short');
            }
            $value = "retained-$index";
            // This entry must be decoded even though the preceding field made the block invalid.
            $block .= $field('x-dynamic', $value, true);
            $peer->block($id, $block, $phase !== 'unterminated trailer', strlen($block) - 3);
            $response = $peer->client->recv(2);
            Assert::same([$response->streamId, $response->statusCode, $response->errCode],
                [$id, SWOOLE_HTTP_CLIENT_ESTATUS_SERVER_RESET, SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR], "case $index");
            $peer->assertReset($id);

            $good = $peer->request();
            $peer->block($good, $status . $field('content-length', '2') . "\xbe", false, 3);
            $peer->send(SWOOLE_HTTP2_TYPE_DATA, 1, $good, 'OK');
            $response = $peer->client->recv(2);
            Assert::same([$response->statusCode, $response->data, $response->headers['x-dynamic']],
                [200, 'OK', $value], "HPACK after case $index");
        }

        // Informational responses must not make the final header block look like trailers.
        $id = $peer->request();
        $peer->headers($id, 103, [], false, 3);
        $peer->headers($id, 200, [['content-length', '2']], false, 4);
        $peer->send(SWOOLE_HTTP2_TYPE_DATA, 0, $id, 'OK');
        $peer->block($id, $field('x-trailer', 'done'), true, 3);
        $response = $peer->client->recv(2);
        Assert::same([$response->statusCode, $response->data, $response->trailers['x-trailer']], [200, 'OK', 'done']);

        // Flags on an unknown extension frame cannot end a response early.
        $id = $peer->request();
        $peer->headers($id, 200, [['content-length', '2']], false);
        $peer->send(15, 1, $id, 'extension');
        $peer->send(SWOOLE_HTTP2_TYPE_DATA, 1, $id, 'OK');
        $response = $peer->client->recv(2);
        Assert::same([$response->statusCode, $response->data], [200, 'OK']);
    } finally {
        $peer->close();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
