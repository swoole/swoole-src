--TEST--
swoole_http_client_coro: reserved opcodes and RSV bits from the server fail the connection
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Socket;
use Swoole\WebSocket\Frame;

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

// A raw server that completes the handshake, waits for one client frame, then sends $frames and closes.
function fake_server(string $frames, bool $accept_compression): int
{
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    go(function () use ($listener, $frames, $accept_compression) {
        $conn = $listener->accept(2);
        $request = $conn->recv(65536, 2);
        Assert::same(preg_match('/Sec-WebSocket-Key: (\S+)/i', $request, $m), 1);
        $accept = base64_encode(sha1($m[1] . WS_GUID, true));
        $conn->send("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            . "Sec-WebSocket-Accept: {$accept}\r\n"
            . ($accept_compression ? "Sec-WebSocket-Extensions: permessage-deflate\r\n" : '')
            . "\r\n");
        // Wait for the client's frame so the bad frame is not read together with the 101 response.
        Assert::notEmpty($conn->recv(1024, 2));
        $conn->send($frames);
        Co::sleep(0.5);
        $conn->close();
        $listener->close();
    });
    return $listener->getsockname()['port'];
}

// Malformed frames are logged as warnings; keep them out of the test output.
Co::set(['log_level' => SWOOLE_LOG_NONE]);
Co\run(function () {
    // [frames, client offers compression, server accepts compression]
    $cases = [
        'reserved opcode' => ["\x83\x02ab", false, false],
        'rsv2' => ["\xa1\x02ab", false, false],
        'rsv3' => ["\x91\x02ab", false, false],
        'rsv1 without offer' => ["\xc1\x02ab", false, false],
        'rsv1 with declined offer' => ["\xc1\x02ab", true, false],
        'rsv1 on continuation' => ["\x01\x02ab\xc0\x02cd", true, true],
        'lone continuation' => ["\x80\x02ab", false, false],
        'text frame inside a fragmented message' => ["\x01\x02ab\x81\x02cd", false, false],
    ];
    foreach ($cases as $name => [$frames, $offer, $accept]) {
        // The invalid frame is followed by a valid one, which must never be delivered.
        $http = new Client('127.0.0.1', fake_server($frames . "\x81\x02ok", $accept));
        $http->set(['websocket_compression' => $offer]);
        Assert::true($http->upgrade('/'), $name);
        Assert::true($http->push('hi'), $name);
        Assert::false($http->recv(2), $name);
        Assert::same(swoole_last_error(), SWOOLE_ERROR_PROTOCOL_ERROR, $name);
        Assert::false($http->connected, "{$name}: connection stays open");
        Assert::false($http->recv(2), "{$name}: later frame delivered");
    }

    // Compressed first fragments are still accepted when the server negotiated permessage-deflate.
    if (defined('SWOOLE_HAVE_ZLIB')) {
        $packed = Frame::pack('ab', SWOOLE_WEBSOCKET_OPCODE_TEXT, SWOOLE_WEBSOCKET_FLAG_FIN | SWOOLE_WEBSOCKET_FLAG_COMPRESS);
        $http = new Client('127.0.0.1', fake_server($packed, true));
        $http->set(['websocket_compression' => true]);
        Assert::true($http->upgrade('/'));
        Assert::true($http->push('hi'));
        $frame = $http->recv(2);
        Assert::isInstanceOf($frame, Swoole\WebSocket\Frame::class);
        Assert::same($frame->data, 'ab');
    }
    echo "DONE\n";
});
?>
--EXPECT--
DONE
