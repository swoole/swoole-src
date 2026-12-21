--TEST--
swoole_http_server: status reason phrase must not split the response
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    try {
        $socket = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort());
        stream_set_timeout($socket, 3);
        $request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        Assert::same(fwrite($socket, $request), strlen($request));
        $response = stream_get_contents($socket);
        Assert::false(stream_get_meta_data($socket)['timed_out']);
        fclose($socket);
        [$header, $body] = explode("\r\n\r\n", $response, 2);
        Assert::same(explode("\r\n", $header, 2)[0], 'HTTP/1.1 201 Created');
        Assert::notContains($header, 'X-Injected');
        Assert::notContains($header, "\0");
        Assert::same($body, 'OK');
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
        Assert::false(@$response->status(200, "OK\r\nX-Injected: 1\r\n\r\n<html>evil"));
        Assert::false(@$response->status(200, "OK\nX-Injected: 1"));
        Assert::false(@$response->status(200, "OK\0"));
        Assert::true($response->status(201, 'Created'));
        Assert::true($response->end('OK'));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
