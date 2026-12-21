--TEST--
swoole_http_server: response property slots preserve references and array copies
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    try {
        Swoole\Coroutine\run(function () use ($pm) {
            $client = new Swoole\Coroutine\Http\Client('127.0.0.1', $pm->getFreePort());
            for ($i = 0; $i < 3; $i++) {
                Assert::true($client->get('/?key=value'));
                Assert::same($client->statusCode, 200);
                Assert::same($client->body, 'OK');
                Assert::same($client->headers['x-slot'], 'value');
                Assert::same($client->headers['x-checksum'], 'done');
                Assert::same($client->cookies['token'], 'yes');
            }
            $client->close();
        });
    } finally {
        $pm->kill();
    }
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set(['log_file' => '/dev/null', 'http_compression' => false]);
    $server->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $server->on('Request', function ($request, $response) {
        Assert::same($request->get, ['key' => 'value']);
        $response->header = [];
        $response->cookie = [];
        $response->trailer = [];
        $headers = &$response->header;
        $cookies = &$response->cookie;
        $trailers = &$response->trailer;
        $headerCopy = $headers;
        $cookieCopy = $cookies;
        $trailerCopy = $trailers;
        Assert::true($response->header('X-Slot', 'value'));
        Assert::true($response->header('Trailer', 'X-Checksum'));
        Assert::true($response->cookie('token', 'yes'));
        Assert::true($response->trailer('X-Checksum', 'done'));
        Assert::same($headers['X-Slot'], 'value');
        Assert::count($cookies, 1);
        Assert::same($trailers['x-checksum'], 'done');
        Assert::same($headerCopy, []);
        Assert::same($cookieCopy, []);
        Assert::same($trailerCopy, []);
        Assert::true($response->write('O'));
        Assert::true($response->end('K'));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
