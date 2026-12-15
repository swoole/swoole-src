--TEST--
swoole_http_server: PROCESS keeps binary HTTP request bodies intact on a reused connection
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/ipc_single_packet.inc';

ipcServer(function ($request, $response) {
    static $previous = '';
    $body = $request->rawContent();
    $response->end(hash('sha256', $previous . $body));
    $previous = $body;
}, function ($port) {
    $client = new Swoole\Coroutine\Http\Client('127.0.0.1', $port);
    $client->set(['timeout' => 5, 'keep_alive' => true]);
    $client->setHeaders(['Content-Type' => 'application/octet-stream']);
    $previous = '';
    foreach ([1, 511, 8192, 32000, 70000, 512, 160000, 9] as $length) {
        $body = pack('N', $length) . str_repeat("\0", $length);
        Assert::true($client->post('/echo', $body));
        Assert::same($client->statusCode, 200);
        Assert::same($client->body, hash('sha256', $previous . $body));
        $previous = $body;
    }
    $client->close();
}, [], 'request');

echo "DONE\n";
?>
--EXPECT--
DONE
