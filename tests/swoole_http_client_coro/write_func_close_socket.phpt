--TEST--
swoole_http_client_coro: write_func closing $client->socket directly fails the request cleanly
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Http\Server;

Coroutine\run(function () {
    $server = new Server('127.0.0.1', 0);
    $server->handle('/', function ($request, $response) {
        foreach ([str_repeat('a', 32), str_repeat('b', 32)] as $chunk) {
            if (!$response->write($chunk)) {
                return;
            }
            Coroutine::sleep(0.02);
        }
        $response->end();
    });
    Coroutine::create(fn () => $server->start());
    try {
        foreach (['close'] as $how) {
            $calls = 0;
            $drop = true;
            $client = new Client('127.0.0.1', $server->port);
            $client->set(['timeout' => 2, 'write_func' => function (Client $client, $data) use (&$calls, &$drop, $how) {
                $calls++;
                if (!$drop) {
                    return;
                }
                // Closing the Socket object must route through Client::close(), not free
                // the native socket while the parser still owns it.
                $client->socket->close();
            }]);
            if ($client->get('/') !== false || $calls !== 1 || $client->connected || $client->errCode === 0
                || $client->statusCode !== SWOOLE_HTTP_CLIENT_ESTATUS_SERVER_RESET) {
                throw new RuntimeException("$how: request did not fail cleanly");
            }
            // The client object stays usable.
            $drop = false;
            $calls = 0;
            if (!$client->get('/') || $client->statusCode !== 200 || $calls !== 2) {
                throw new RuntimeException("$how: client could not be reused: code={$client->errCode} msg={$client->errMsg}");
            }
            $client->close();
        }
        echo "DONE\n";
    } finally {
        $server->shutdown();
    }
});
?>
--EXPECT--
DONE