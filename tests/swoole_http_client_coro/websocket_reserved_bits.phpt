--TEST--
swoole_http_client_coro: reserved opcodes and RSV bits from the server fail the connection
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/websocket_frames.php';

use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Socket;
use Swoole\WebSocket\Frame;

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

// A raw server that completes the handshake, waits for one client frame, then sends $frames and closes.
function fake_server(string $frames, string $extension = '', bool $extensionFirst = false): int
{
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    go(function () use ($listener, $frames, $extension, $extensionFirst) {
        $conn = $listener->accept(2);
        $request = $conn->recv(65536, 2);
        Assert::same(preg_match('/Sec-WebSocket-Key: (\S+)/i', $request, $m), 1);
        $accept = base64_encode(sha1($m[1] . WS_GUID, true));
        $upgrade = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {$accept}\r\n";
        $extensions = $extension === '' ? '' : "Sec-WebSocket-Extensions: {$extension}\r\n";
        $conn->sendAll("HTTP/1.1 101 Switching Protocols\r\n"
            . ($extensionFirst ? $extensions . $upgrade : $upgrade . $extensions) . "\r\n");
        // Keep the test frames separate from the 101 response.
        Assert::notEmpty($conn->recv(1024, 2));
        $conn->sendAll($frames);
        // Keep the peer open until the client closes the connection.
        $conn->recv(1024, 2);
        $conn->close();
        $listener->close();
    });
    return $listener->getsockname()['port'];
}

// Malformed frames are logged as warnings; keep them out of the test output.
Co::set(['log_level' => SWOOLE_LOG_NONE]);
Co\run(function () {
    $cases = [];
    foreach (ws_invalid_frames(false) as $name => $frames) {
        $cases[$name] = [$frames, false, ''];
    }
    $compressed = ws_test_frame(0xc1, WS_DEFLATED_HELLO, false);
    $cases['declined offer'] = [$compressed, true, ''];
    if (defined('SWOOLE_HAVE_ZLIB')) {
        $cases['similar extension name'] = [$compressed, true, 'x-permessage-deflate'];
        $cases['quoted parameter'] = [$compressed, true, 'other; p=", permessage-deflate"'];
        $cases['rsv1 on continuation'] = ["\x01\x02ab\xc0\x02cd", true, 'permessage-deflate'];
    }
    foreach ($cases as $name => [$frames, $offer, $extension]) {
        // The invalid frame is followed by a valid one, which must never be delivered.
        $http = new Client('127.0.0.1', fake_server($frames . "\x81\x02ok", $extension));
        $http->set(['websocket_compression' => $offer]);
        Assert::true($http->upgrade('/'), $name);
        Assert::true($http->push('hi'), $name);
        Assert::false($http->recv(2), $name);
        Assert::same(swoole_last_error(), SWOOLE_ERROR_PROTOCOL_ERROR, $name);
        Assert::false($http->connected, "{$name}: connection stays open");
        Assert::false($http->recv(2), "{$name}: later frame delivered");
    }

    if (defined('SWOOLE_HAVE_ZLIB')) {
        $extension = 'permessage-deflate; server_no_context_takeover';
        foreach ([false, true] as $extensionFirst) {
            $port = fake_server($compressed . ws_fragmented_hello(false), $extension, $extensionFirst);
            $http = new Client('127.0.0.1', $port);
            $http->set(['websocket_compression' => true]);
            Assert::true($http->upgrade('/'));
            Assert::true($http->push('hi'));
            for ($i = 0; $i < 2; $i++) {
                $frame = $http->recv(2);
                Assert::isInstanceOf($frame, Frame::class);
                Assert::same($frame->data, 'Hello');
            }
            Assert::true($http->connected);
            $http->close();
        }
    }
    echo "DONE\n";
});
?>
--EXPECT--
DONE
