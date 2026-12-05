--TEST--
swoole_http_server_coro: reserved opcodes and RSV bits fail the connection
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Client;
use Swoole\Coroutine\Http\Server;
use Swoole\Http\Request;
use Swoole\Http\Response;

function echo_server(bool $compression): Server
{
    $server = new Server('127.0.0.1');
    $server->set(['websocket_compression' => $compression]);
    $server->handle('/', function (Request $request, Response $ws) {
        if ($ws->upgrade()) {
            while ($frame = $ws->recv()) {
                $ws->push($frame->data);
            }
            // '' is a normal peer close; false is the protocol error from the cases below.
            if ($frame === false) {
                Assert::same(swoole_last_error(), SWOOLE_ERROR_PROTOCOL_ERROR);
            }
        }
    });
    go(fn () => $server->start());
    return $server;
}

function ws_handshake(int $port, bool $offer_compression, bool $negotiated): Client
{
    $cli = new Client(SWOOLE_SOCK_TCP);
    Assert::true($cli->connect('127.0.0.1', $port, 2));
    $cli->send("GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        . "Sec-WebSocket-Key: x3JJHMbDL1EzLkh9GBhXDw==\r\nSec-WebSocket-Version: 13\r\n"
        . ($offer_compression ? "Sec-WebSocket-Extensions: permessage-deflate\r\n" : '')
        . "\r\n");
    $response = $cli->recv(2);
    Assert::contains($response, 'HTTP/1.1 101 Switching Protocols');
    Assert::same(stripos($response, 'permessage-deflate') !== false, $negotiated);
    return $cli;
}

// Malformed frames are logged as warnings; keep them out of the test output.
Co::set(['log_level' => SWOOLE_LOG_NONE]);
Co\run(function () {
    $plain = echo_server(false);
    $deflate = echo_server(true);

    // [frames, server, client offers compression, compression negotiated]
    $cases = [
        'reserved opcode' => ["\x83\x02ab", $plain, false, false],
        'rsv2' => ["\xa1\x02ab", $plain, false, false],
        'rsv3' => ["\x91\x02ab", $plain, false, false],
        'rsv1 without offer' => ["\xc1\x02ab", $plain, false, false],
        'rsv1 with declined offer' => ["\xc1\x02ab", $plain, true, false],
        'rsv1 on continuation' => ["\x01\x02ab\xc0\x02cd", $deflate, true, true],
        'lone continuation' => ["\x80\x02ab", $plain, false, false],
        'text frame inside a fragmented message' => ["\x01\x02ab\x81\x02cd", $plain, false, false],
    ];
    foreach ($cases as $name => [$frames, $server, $offer, $negotiated]) {
        $cli = ws_handshake($server->port, $offer, $negotiated);
        // The invalid frame is followed by a valid one, which must never be echoed.
        $cli->send($frames . "\x81\x02ok");
        // The server closes with unread input still queued, so the peer may see EOF or a reset.
        $received = $cli->recv(2);
        Assert::true($received === '' || ($received === false && $cli->errCode === SOCKET_ECONNRESET),
            "{$name}: connection stays open");
        $cli->close();
    }

    // A well-formed frame on a fresh connection is still echoed.
    $cli = ws_handshake($plain->port, true, false);
    $cli->send("\x81\x02ab");
    Assert::same($cli->recv(2), "\x81\x02ab");
    $cli->close();

    $plain->shutdown();
    $deflate->shutdown();
    echo "DONE\n";
});
?>
--EXPECT--
DONE
