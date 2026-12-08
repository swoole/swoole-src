--TEST--
swoole_http_client_coro: Client::close() after a direct socket close reports no connection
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
        Assert::false($client->close());
        Assert::same($client->errCode, SWOOLE_ERROR_CLIENT_NO_CONNECTION);
    } finally {
        $server->shutdown();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE