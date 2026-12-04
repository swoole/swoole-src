--TEST--
swoole_http_client_coro: closing the socket directly outside a request detaches the client
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Http\Server;
use SwooleTest\Assert;

Assert::setThrowException(true);
Coroutine\run(function () {
    $server = new Server('127.0.0.1', 0);
    $server->handle('/', function ($request, $response) {
        $response->end('ok');
    });
    Coroutine::create(fn () => $server->start());
    try {
        $client = new Client('127.0.0.1', $server->port);
        Assert::true($client->get('/'));
        $socket = $client->socket;
        Assert::true($socket->close());
        Assert::true($socket->isClosed());
        Assert::false($client->connected);
        Assert::null($client->socket);
        Assert::false($client->getsockname());
        Assert::same($client->errCode, SWOOLE_ERROR_CLIENT_NO_CONNECTION);
        $client->close();
    } finally {
        $server->shutdown();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE