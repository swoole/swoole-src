--TEST--
swoole_http_server: end with data combines the chunk terminator only when it fits
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

// The 8192-byte write buffer needs four hex digits and two CRLFs for these chunks.
// Leave exactly five bytes for the terminator, then one byte too few.
const END_SENDS = [8192 - 8 - 5 => 1, 8192 - 8 - 4 => 2, 0 => 1];

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    try {
        foreach (END_SENDS as $size => $sends) {
            $client = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort());
            stream_set_timeout($client, 3);
            fwrite($client, "GET /$size HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            $headers = stream_get_line($client, 65536, "\r\n\r\n");
            Assert::contains($headers, 'Transfer-Encoding: chunked');
            $tail = $size ? dechex($size) . "\r\n" . str_repeat("\0", $size) . "\r\n" : '';
            Assert::same(stream_get_contents($client), "1\r\na\r\n" . $tail . "0\r\n\r\n");
            fclose($client);
        }
        Assert::true($pm->wait());
    } finally {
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
        $size = (int) substr($request->server['request_uri'], 1);
        Assert::true($response->write('a'));
        $before = $server->stats()['response_count'];
        Assert::true($response->end(str_repeat("\0", $size)));
        Assert::same($server->stats()['response_count'] - $before, END_SENDS[$size]);
        if ($size === 0) {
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
