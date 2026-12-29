--TEST--
swoole_http2_client_coro: validate response lengths, bodyless responses and CONNECT exceptions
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
    $survivor = $peer->request();
    // [method, status, fields, content (null ends at HEADERS), accepted]
    $cases = [
        ['GET', 200, [], 'unbounded by a declared length', true],
        ['GET', 200, [['content-length', '0']], '', true],
        ['GET', 200, [['content-length', '5']], 'short', true],
        ['GET', 200, [['content-length', '17']], null, false],
        ['GET', 200, [['content-length', '17'], ['content-length', '5']], 'short', false],
        ['GET', 200, [['content-length', '5'], ['content-length', '17']], 'short', false],
        ['GET', 200, [['content-length', '5'], ['content-length', '05']], 'short', true],
        ['HEAD', 200, [['content-length', '17']], null, true],
        ['HEAD', 200, [['content-length', '17'], ['content-encoding', 'gzip']], null, true],
        ['HEAD', 200, [['content-length', '17']], 'bad', false],
        ['HEAD', 200, [], 'bad', false],
        ['GET', 204, [['content-length', '17']], null, true],
        ['GET', 204, [], 'bad', false],
        ['GET', 304, [['content-length', '17']], null, true],
        ['GET', 304, [['content-length', '17']], 'bad', false],
        ['CONNECT', 200, [['content-length', '0']], 'tunnel', true],
        ['CONNECT', 200, [['content-length', 'abc'], ['content-length', '-1']], 'tunnel', true],
        ['CONNECT', 200, [['content-length', '0'], ['content-encoding', 'gzip']], 'tunnel', true],
        ['CONNECT', 400, [['content-length', '17']], 'short', false],
    ];
    foreach (['', '-1', '+5', 'abc', '5x', ' 5', '5 ', '5, 5', '18446744073709551616'] as $length) {
        $cases[] = ['GET', 200, [['content-length', $length]], 'short', false];
    }
    // These values fit uint64_t: ending after five bytes must not disable the comparison.
    foreach (['9223372036854775808', '18446744073709551615'] as $length) {
        $cases[] = ['GET', 200, [['content-length', $length]], 'short', false];
    }
    try {
        foreach ($cases as $index => [$method, $status, $fields, $body, $accepted]) {
            $id = $peer->request($method);
            $peer->headers($id, $status, $fields, $body === null);
            if ($body !== null) {
                $peer->send(SWOOLE_HTTP2_TYPE_DATA, 1, $id, $body);
            }
            $response = $peer->client->recv(2);
            Assert::same($response->streamId, $id, "case $index");
            if ($accepted) {
                Assert::same($response->statusCode, $status, "case $index");
                Assert::same((string) $response->data, (string) $body, "case $index");
            } else {
                Assert::same([$response->statusCode, $response->errCode],
                    [SWOOLE_HTTP_CLIENT_ESTATUS_SERVER_RESET, SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR], "case $index");
                $peer->assertReset($id);
            }
        }
        $peer->headers($survivor, 200, [['content-length', '2']], false);
        $peer->send(SWOOLE_HTTP2_TYPE_DATA, 1, $survivor, 'OK');
        $response = $peer->client->recv(2);
        Assert::same([$response->streamId, $response->statusCode, $response->data], [$survivor, 200, 'OK']);
    } finally {
        $peer->close();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
