--TEST--
swoole_http2_server: reset a request whose body does not match its content-length
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$pm = new ProcessManager;
$pm->parentFunc = function ($pid) use ($pm) {
    Co\run(function () use ($pm) {
        $client = new Swoole\Coroutine\Http2\Client('127.0.0.1', $pm->getFreePort());
        Assert::true($client->connect());
        $request = function (array $headers, bool $pipeline = true) use ($client) {
            $request = new Swoole\Http2\Request();
            $request->method = 'POST';
            $request->pipeline = $pipeline;
            $request->headers = $headers;
            $id = $client->send($request);
            Assert::greaterThan($id, 0);
            return $id;
        };
        $recv = function (int $id) use ($client) {
            $response = $client->recv(5);
            Assert::same($response->streamId, $id);
            return $response;
        };
        $assertReset = function (int $id) use ($recv) {
            $response = $recv($id);
            Assert::same($response->statusCode, SWOOLE_HTTP_CLIENT_ESTATUS_SERVER_RESET);
            Assert::same($response->errCode, SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR);
        };

        // An upload that ends before its declared length resets its stream instead of reaching the handler.
        $id = $request(['content-length' => '17']);
        Assert::true($client->write($id, 'short', true));
        $assertReset($id);

        // An upload that goes past its declared length is reset without waiting for the end of the stream.
        $id = $request(['content-length' => '5']);
        Assert::true($client->write($id, str_repeat('x', 17), false));
        $assertReset($id);

        // A request that declares a length but ends with its headers sends no body.
        $assertReset($request(['content-length' => '5'], false));

        // Conflicting values reset the stream as soon as the headers arrive.
        $assertReset($request(['content-length' => '5', 'Content-Length' => '17']));

        // A matching upload on the same connection is still handled.
        $id = $request(['content-length' => '5']);
        Assert::true($client->write($id, 'short', true));
        $response = $recv($id);
        Assert::same([$response->statusCode, $response->data], [200, 'short']);
        $client->close();
    });
    $pm->kill();
};
$pm->childFunc = function () use ($pm) {
    $http = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $http->set([
        'worker_num' => 1,
        'log_file' => '/dev/null',
        'open_http2_protocol' => true,
    ]);
    $http->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function (Swoole\Http\Request $request, Swoole\Http\Response $response) {
        echo $request->header['content-length'], PHP_EOL;
        $response->end($request->rawContent());
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
5
