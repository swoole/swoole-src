--TEST--
swoole_http2_client_coro: repeated content-encoding headers decode once and do not leak zlib state
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('zlib');
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http2\Client;
use Swoole\Coroutine\Socket;
use Swoole\Http2\Request;
use Swoole\Http2\Response;
use SwooleTest\Assert;

Assert::setThrowException(true);

function readPeerFrame(Socket $peer): array
{
    $header = $peer->recvAll(9, 2);
    Assert::same(strlen($header), 9);
    $length = unpack('N', "\0" . substr($header, 0, 3))[1];
    $payload = $length ? $peer->recvAll($length, 2) : '';
    return [ord($header[3]), unpack('N', substr($header, 5, 4))[1], $payload];
}

Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    $client = new Client('127.0.0.1', $listener->getsockname()['port']);
    Assert::true($client->connect());
    $peer = $listener->accept(2);
    Assert::isInstanceOf($peer, Socket::class);
    Assert::same($peer->recvAll(24, 2), "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    Assert::same(readPeerFrame($peer)[0], SWOOLE_HTTP2_TYPE_SETTINGS);
    Assert::same($peer->sendAll(http2_test_frame(4, 0, 0)), 9);

    $body = gzencode('hello');
    // :status 200, then "content-encoding: gzip" three times (literal with indexed name 26).
    $block = "\x88" . str_repeat("\x0f\x0b\x04gzip", 3);
    $rounds = 100;
    $before = null;
    for ($i = 0; $i < $rounds; $i++) {
        $id = $client->send(new Request());
        Assert::greaterThan($id, 0);
        do {
            [$type, $streamId] = readPeerFrame($peer);
        } while ($type !== SWOOLE_HTTP2_TYPE_HEADERS);
        Assert::same($streamId, $id);
        $frames = http2_test_frame(1, 4, $id, $block) . http2_test_frame(0, 1, $id, $body);
        Assert::same($peer->sendAll($frames), strlen($frames));
        $response = $client->recv(2);
        Assert::isInstanceOf($response, Response::class);
        Assert::same($response->data, 'hello');
        Assert::same($response->headers['content-encoding'], 'gzip');
        unset($response);
        if ($i === 9) {
            $before = memory_get_usage();
        }
    }
    // Each leaked inflate state costs tens of KiB; 90 further responses must not show up as growth.
    Assert::lessThan(memory_get_usage() - $before, 512 * 1024, 'zlib state leaked across responses');
    Assert::true($client->connected);
    $client->close();
    $peer->close();
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
