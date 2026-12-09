--TEST--
swoole_http_server_coro: preserve compression preferences on each HTTP/2 stream
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_class_not_exist('Swoole\Coroutine\Http\Server');
skip_if_no_http2();
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';
require __DIR__ . '/../include/http_compression_preferred.inc';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Server;
use Swoole\Coroutine\Http2\Client;
use Swoole\Http2\Request;
use SwooleTest\Assert;

Assert::setThrowException(true);
Coroutine\run(function () {
    foreach (['gzip', 'deflate'] as $preferred) {
        $server = new Server('127.0.0.1', 0);
        $server->set([
            'http_compression' => true,
            'http_compression_min_length' => 128,
            'http_compression_preferred' => constant('SWOOLE_HTTP_COMPRESS_' . strtoupper($preferred)),
        ]);
        $server->handle('/', fn ($request, $response) => $response->end(compression_preferred_body()));
        $cid = Coroutine::create(fn () => Assert::true($server->start()));
        $client = new Client('127.0.0.1', $server->port);
        $client->set(['timeout' => 5]);
        try {
            Assert::true($client->connect());
            foreach (compression_preferred_cases($preferred) as [$encoding, $expected]) {
                $request = new Request;
                $request->headers = ['Host' => '127.0.0.1'];
                if ($encoding !== null) {
                    $request->headers['Accept-Encoding'] = $encoding;
                }
                Assert::assert($client->send($request));
                $response = $client->recv();
                Assert::assert($response);
                Assert::same($response->statusCode, 200);
                Assert::same($response->headers['content-encoding'] ?? null, $expected);
                // The HTTP/2 client only automatically decodes gzip.
                if ($expected === 'deflate') {
                    Assert::same(gzuncompress($response->data), compression_preferred_body());
                } elseif ($expected === null || $expected === 'gzip') {
                    Assert::same($response->data, compression_preferred_body());
                }
            }
        } finally {
            $client->close();
            $server->shutdown();
            if (Coroutine::exists($cid)) {
                Assert::true(Coroutine::join([$cid]));
            }
        }
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
