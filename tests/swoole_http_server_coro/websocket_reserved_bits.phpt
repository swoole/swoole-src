--TEST--
swoole_http_server_coro: reserved opcodes and RSV bits fail the connection
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/websocket_frames.php';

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

// Malformed frames are logged as warnings; keep them out of the test output.
Co::set(['log_level' => SWOOLE_LOG_NONE]);
Co\run(function () {
    $server = echo_server(true);
    ws_check_server_frames($server->port);
    $server->shutdown();

    $plain = echo_server(false);
    ws_assert_rejected(ws_handshake($plain->port, true, false),
        ws_test_frame(0xc1, WS_DEFLATED_HELLO, true), 'rsv1 with declined offer');
    $plain->shutdown();
    echo "DONE\n";
});
?>
--EXPECT--
DONE
