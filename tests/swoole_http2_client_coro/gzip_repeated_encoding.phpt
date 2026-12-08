--TEST--
swoole_http2_client_coro: a repeated or trailing Content-Encoding does not reinitialise the gzip decoder
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('zlib');
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_raw_peer.php';

Swoole\Coroutine\run(function () {
    // Literal Content-Encoding, indexed name 26, followed by "gzip".
    $gzip = "\x0f\x0b\x04gzip";

    // The same field twice must decode the body once.
    [$client, $peer] = http2_peer_open();
    http2_peer_send($peer, http2_test_frame(1, 4, 1, "\x88" . $gzip . $gzip)
        . http2_test_frame(0, 1, 1, gzencode('one')));
    $response = $client->recv(2);
    Assert::isInstanceOf($response, Swoole\Http2\Response::class);
    Assert::same($response->data, 'one');
    Assert::same($response->headers['content-encoding'], 'gzip');
    Assert::true($client->connected);
    $client->close();
    $peer->close();

    // A trailer cannot retroactively declare the body encoded.
    [$client, $peer] = http2_peer_open();
    http2_peer_send($peer, http2_test_frame(1, 4, 1, "\x88")
        . http2_test_frame(0, 0, 1, 'plain')
        . http2_test_frame(1, 5, 1, $gzip));
    $response = $client->recv(2);
    Assert::isInstanceOf($response, Swoole\Http2\Response::class);
    Assert::same($response->data, 'plain');
    Assert::same($response->trailers, ['content-encoding' => 'gzip']);
    Assert::true($client->connected);
    $client->close();
    $peer->close();
    echo "DONE\n";
});
?>
--EXPECT--
DONE
