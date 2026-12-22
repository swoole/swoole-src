--TEST--
swoole_http_server_coro: Response::header() writes the header array without sharing it
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Http\Server;

use function Swoole\Coroutine\run;

run(function () {
    $port = get_one_free_port();
    $server = new Server('127.0.0.1', $port);
    $server->handle('/', function ($request, $response) {
        $response->status(405);
        $response->header('Allow', 'GET, HEAD');
        // Replacing a value releases the previous one only after the update is complete.
        $response->header('Allow', 'GET');
        $response->trailer('X-Tr', 'a');
        $response->trailer('X-Tr', 'b');
        $response->end('no');
    });
    go(function () use ($server, $port) {
        $client = new Client('127.0.0.1', $port);
        Assert::true($client->get('/'));
        Assert::same($client->statusCode, 405);
        Assert::same($client->headers['allow'], 'GET');
        $client->close();
        $server->shutdown();
    });
    $server->start();
});
echo "DONE\n";
?>
--EXPECT--
DONE
