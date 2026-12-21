--TEST--
swoole_http2_server: combine Accept-Encoding field lines without sharing weights across streams
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_no_http2();
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
skip_if_function_not_exist('gzuncompress');
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';
require __DIR__ . '/../include/http_compression_negotiation.inc';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Server;
use Swoole\Coroutine\Http2\Client;
use Swoole\Http2\Request;
use SwooleTest\Assert;

Assert::setThrowException(true);
Coroutine\run(function () {
    $server = new Server('127.0.0.1', 0);
    $server->set(['http_compression' => true, 'http_compression_min_length' => 128]);
    $server->handle('/', 'compression_negotiation_response');
    Coroutine::create(fn () => $server->start());
    $client = new Client('127.0.0.1', $server->port);
    $client->set(['timeout' => 3]);
    try {
        Assert::true($client->connect());
        foreach (compression_repeated_encoding_cases() as [$first, $second, $expected]) {
            $request = new Request;
            $request->headers = ['Host' => '127.0.0.1', 'Accept-Encoding' => $first, 'accept-encoding' => $second];
            Assert::assert($client->send($request));
            $response = $client->recv();
            Assert::assert($response);
            Assert::same($response->statusCode, 200);
            Assert::same($response->headers['content-encoding'] ?? null, $expected);
            $body = $expected === 'deflate' ? gzuncompress($response->data) : $response->data;
            Assert::same($body, compression_negotiation_body());
        }
    } finally {
        $client->close();
        $server->shutdown();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
