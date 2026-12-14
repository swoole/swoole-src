--TEST--
swoole_http_server: trailer key and value must not contain CR, LF or NUL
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
        Assert::notContains($response, 'owned');
        Assert::notContains($response, 'X-Injected');
        Assert::notContains($response, 'x-bypass');
        // The only trailer is the valid one, and it terminates the chunked message exactly once.
        Assert::true(str_ends_with($response, "0\r\ncontent-md5: " . md5('hello world') . "\r\n\r\n"), $response);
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
        $response->header('trailer', 'Content-MD5');
        Assert::true($response->write('hello world'));
        $smuggled = "v\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nowned";
        // Helpers store fields; validation is deferred until the final trailer is serialized.
        Assert::true($response->trailer('x-sig', $smuggled));
        Assert::true($response->trailer("x\r\nX-Injected: 1", '1'));
        Assert::true($response->trailer('x-nul', "a\0b"));
        Assert::true($response->trailer('Content-MD5', md5('hello world')));
        // Entries written straight into the public property are filtered when the trailer is built.
        $response->trailer['x-bypass'] = $smuggled;
        Assert::true(@$response->end());
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
