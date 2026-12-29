--TEST--
swoole_http_server: batch the last chunk with trailers only when they fit and preserve long fields
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

// The second field makes the combined block exactly 8192 bytes, then one byte too long.
$fit = 8192 - strlen("0\r\nx-one: a\r\nx-two: \r\n\r\n");
$cases = [0 => 1, $fit => 1, $fit + 1 => 2, 65536 => 2];
$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm, $cases) {
    try {
        foreach ($cases as $size => $sends) {
            $client = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort());
            stream_set_timeout($client, 5);
            fwrite($client, "GET /$size HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            $headers = stream_get_line($client, 65536, "\r\n\r\n");
            Assert::contains($headers, 'Transfer-Encoding: chunked');
            $fields = $size ? "x-one: a\r\nx-two: " . str_repeat('b', $size) . "\r\n" : '';
            Assert::same(stream_get_contents($client), "1\r\na\r\n0\r\n" . $fields . "\r\n");
            fclose($client);
        }
        Assert::true($pm->wait());
    } finally {
        $pm->kill();
    }
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm, $cases) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set(['worker_num' => 1, 'log_file' => '/dev/null']);
    $server->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $server->on('Request', function ($request, $response) use ($server, $pm, $cases) {
        $size = (int) substr($request->server['request_uri'], 1);
        Assert::true($response->write('a'));
        Assert::true($response->trailer('X-One', $size ? 'a' : null));
        if ($size) {
            Assert::true($response->trailer('X-Two', str_repeat('b', $size)));
        }
        $before = $server->stats()['response_count'];
        Assert::true($response->end());
        Assert::same($server->stats()['response_count'] - $before, $cases[$size]);
        if ($size === array_key_last($cases)) {
            $pm->wakeup();
        }
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
