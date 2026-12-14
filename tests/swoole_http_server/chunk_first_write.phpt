--TEST--
swoole_http_server: first write sends headers and a complete chunk together before end
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

const CHUNK_SIZES = [15, 16, 255, 256, 4095, 4096, 65535, 65536];

$pm = new ProcessManager;
$pm->setWaitTimeout(5);
$pm->parentFunc = function () use ($pm) {
    $client = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort());
    stream_set_timeout($client, 3);
    try {
        fwrite($client, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        $headers = stream_get_line($client, 65536, "\r\n\r\n");
        Assert::contains($headers, 'Transfer-Encoding: chunked');
        $first = "3\r\na\0b\r\n";
        Assert::same(stream_get_contents($client, strlen($first)), $first);
        $pm->wakeup();
        $expected = '';
        foreach (CHUNK_SIZES as $size) {
            $expected .= dechex($size) . "\r\n" . str_repeat('x', $size) . "\r\n";
        }
        Assert::same(stream_get_contents($client), $expected . "4\r\ntail\r\n0\r\n\r\n");
    } finally {
        fclose($client);
        $pm->kill();
    }
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set(['worker_num' => 1, 'log_file' => '/dev/null']);
    $server->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $server->on('Request', function ($request, $response) use ($server, $pm) {
        $before = $server->stats()['response_count'];
        Assert::true($response->write("a\0b"));
        Assert::same($server->stats()['response_count'] - $before, 1);
        $pm->wait();
        foreach (CHUNK_SIZES as $size) {
            Assert::true($response->write(str_repeat('x', $size)));
        }
        Assert::true($response->end('tail'));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
