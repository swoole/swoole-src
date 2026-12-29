--TEST--
swoole_http_client_coro: addFile() and download() reject NUL bytes before modifying client state
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Http\Server;

Coroutine\run(function () {
    $server = new Server('127.0.0.1', 0);
    $server->handle('/', fn ($request, $response) => $response->end('body'));
    Coroutine::create(fn () => $server->start());

    $path = tempnam(sys_get_temp_dir(), 'swoole-nul-');
    try {
        $client = new Client('127.0.0.1', $server->port);
        $client->set(['timeout' => 2]);

        Assert::throws(fn () => $client->addFile(TEST_IMAGE . "\0.txt", 'file'), ValueError::class);
        Assert::null($client->uploadFiles);

        Assert::throws(fn () => $client->download('/', $path . "\0.txt", 1), ValueError::class);
        Assert::false($client->connected);
        Assert::null($client->downloadFile);
        Assert::same($client->downloadOffset, 0);
        Assert::same(file_get_contents($path), '');

        Assert::true($client->download('/', $path));
        Assert::same(file_get_contents($path), 'body');
        echo "DONE\n";
    } finally {
        unlink($path);
        $server->shutdown();
    }
});
?>
--EXPECT--
DONE
