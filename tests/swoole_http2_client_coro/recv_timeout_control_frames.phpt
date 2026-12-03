--TEST--
swoole_http2_client_coro: control frames do not restart the recv timeout
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
use Swoole\Coroutine;
use Swoole\Coroutine\Http2\Client;
use Swoole\Coroutine\Socket;

function checkFrame(bool $condition): void
{
    if (!$condition) {
        throw new RuntimeException('HTTP/2 recv deadline assertion failed');
    }
}

function frame(int $type, int $flags, int $stream, string $payload = ''): string
{
    return substr(pack('N', strlen($payload)), 1) . pack('CCN', $type, $flags, $stream) . $payload;
}

Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    checkFrame($listener->bind('127.0.0.1', 0) && $listener->listen());
    Coroutine::create(function () use ($listener) {
        $peer = $listener->accept(2);
        checkFrame($peer instanceof Socket);
        checkFrame($peer->recvAll(24) === "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        do {
            $header = $peer->recvAll(9);
            checkFrame(is_string($header) && strlen($header) === 9);
            $length = unpack('N', "\0" . substr($header, 0, 3))[1];
            if ($length > 0) {
                checkFrame(strlen($peer->recvAll($length)) === $length);
            }
        } while (ord($header[3]) !== 1);
        checkFrame($peer->sendAll(frame(4, 0, 0)) > 0);
        // A PING every 20 ms keeps the connection busy for about 400 ms.
        for ($i = 0; $i < 20; $i++) {
            Coroutine::sleep(0.02);
            $ping = frame(6, 0, 0, str_repeat("\0", 8));
            if ($peer->sendAll($ping) !== strlen($ping)) {
                return;
            }
        }
        $peer->sendAll(frame(1, 4, 1, "\x88") . frame(0, 1, 1, 'ok'));
        while (($received = $peer->recv()) !== '' && $received !== false) {
        }
        $peer->close();
    });
    $client = new Client('127.0.0.1', $listener->getsockname()['port']);
    $client->set(['timeout' => 5]);
    checkFrame($client->connect());
    checkFrame($client->send(new Swoole\Http2\Request) === 1);
    $start = microtime(true);
    checkFrame($client->recv(0.1) === false);
    $elapsed = microtime(true) - $start;
    checkFrame($client->errCode === SOCKET_ETIMEDOUT);
    // Restarting the budget for every PING would make this wait several times longer.
    checkFrame($elapsed >= 0.09 && $elapsed < 0.25);
    $response = $client->recv(5);
    checkFrame($response instanceof Swoole\Http2\Response && $response->data === 'ok');
    $client->close();
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
