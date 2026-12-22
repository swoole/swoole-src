--TEST--
swoole_http_client_coro: owner-routed socket close leaves the Socket error properties clean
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
        Assert::same($socket->errCode, 0);
        Assert::same($socket->errMsg, '');
        $client->close();
    } finally {
        $server->shutdown();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE