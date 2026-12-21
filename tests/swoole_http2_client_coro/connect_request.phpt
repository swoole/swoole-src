--TEST--
swoole_http2_client_coro: send CONNECT with authority and without path or scheme
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use SwooleTest\Assert;

Assert::setThrowException(true);
Swoole\Coroutine\run(function () {
    $server = new Swoole\Coroutine\Http\Server('127.0.0.1', 0);
    $server->handle('/', static function ($request, $response) {
        Assert::same($request->server['request_method'], 'CONNECT');
        Assert::same($request->header['host'], 'target.example:443');
        Assert::false(isset($request->server['request_uri']));
        $response->end('connected');
    });
    go(static fn() => $server->start());
    $client = new Swoole\Coroutine\Http2\Client('127.0.0.1', $server->port);
    try {
        Assert::true($client->connect());
        $request = new Swoole\Http2\Request;
        $request->method = 'CONNECT';
        $request->headers = ['host' => 'target.example:443'];
        Assert::greaterThan($client->send($request), 0);
        $response = $client->recv(2);
        Assert::same([$response->statusCode, $response->data], [200, 'connected']);
    } finally {
        $client->close();
        $server->shutdown();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
