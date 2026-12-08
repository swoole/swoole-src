--TEST--
swoole_http_client_coro: client reconnects after its socket was closed directly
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
        Assert::true($client->socket->close());
        Assert::true($client->get('/'));
        Assert::same($client->statusCode, 200);
        Assert::same($client->body, 'ok');
        Assert::true($client->connected);
        $client->close();
    } finally {
        $server->shutdown();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE