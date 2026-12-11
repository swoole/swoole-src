--TEST--
swoole_http2_client_coro: a response whose content does not match its content-length resets only that stream
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http2\Client;
use Swoole\Coroutine\Socket;
use Swoole\Http2\Request;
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

function sendPeerFrames(Socket $peer, string $frames): void
{
    Assert::same($peer->sendAll($frames), strlen($frames));
}

// Literal content-length (indexed name 28).
function contentLength(string $value): string
{
    return "\x0f\x0d" . chr(strlen($value)) . $value;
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
    sendPeerFrames($peer, http2_test_frame(SWOOLE_HTTP2_TYPE_SETTINGS, 0, 0));

    $request = function () use ($client, $peer): int {
        $id = $client->send(new Request());
        Assert::greaterThan($id, 0);
        Assert::same(array_slice(readPeerFrame($peer), 0, 2), [SWOOLE_HTTP2_TYPE_HEADERS, $id]);
        return $id;
    };

    // A short body resets its own stream and leaves another in-flight stream usable.
    $short = $request();
    $next = $request();
    sendPeerFrames(
        $peer,
        http2_test_frame(SWOOLE_HTTP2_TYPE_HEADERS, 4, $short, "\x88" . contentLength('17'))
            . http2_test_frame(SWOOLE_HTTP2_TYPE_DATA, 1, $short, 'short')
    );
    $response = $client->recv(2);
    Assert::same($response->streamId, $short);
    Assert::same($response->statusCode, SWOOLE_HTTP_CLIENT_ESTATUS_SERVER_RESET);
    Assert::same($response->errCode, SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR);
    do {
        $frame = readPeerFrame($peer);
    } while ($frame[0] === SWOOLE_HTTP2_TYPE_SETTINGS);
    Assert::same($frame, [SWOOLE_HTTP2_TYPE_RST_STREAM, $short, pack('N', SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR)]);
    sendPeerFrames(
        $peer,
        http2_test_frame(SWOOLE_HTTP2_TYPE_HEADERS, 4, $next, "\x88" . contentLength('2'))
            . http2_test_frame(SWOOLE_HTTP2_TYPE_DATA, 1, $next, 'OK')
    );
    $response = $client->recv(2);
    Assert::same([$response->streamId, $response->statusCode, $response->data], [$next, 200, 'OK']);

    // Padding does not count toward the declared length.
    $id = $request();
    sendPeerFrames(
        $peer,
        http2_test_frame(SWOOLE_HTTP2_TYPE_HEADERS, 4, $id, "\x88" . contentLength('5'))
            . http2_test_frame(SWOOLE_HTTP2_TYPE_DATA, 0x8 | 1, $id, "\x03short\0\0\0")
    );
    $response = $client->recv(2);
    Assert::same([$response->statusCode, $response->data], [200, 'short']);

    // 204 and 304 responses have no content, whatever length they declare.
    foreach (["\x89" => 204, "\x8b" => 304] as $status => $code) {
        $id = $request();
        sendPeerFrames($peer, http2_test_frame(SWOOLE_HTTP2_TYPE_HEADERS, 5, $id, $status . contentLength('17')));
        $response = $client->recv(2);
        Assert::same([$response->streamId, $response->statusCode], [$id, $code]);
    }
    Assert::true($client->connected);
    $client->close();
    $peer->close();
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
