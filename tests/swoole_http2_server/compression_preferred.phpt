--TEST--
swoole_http2_server: compression preference respects qvalues and client exclusions
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_class_not_exist('Swoole\Http\Server');
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/http_compression_preferred.inc';

Assert::setThrowException(true);
foreach (['gzip', 'deflate'] as $preferred) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm, $preferred) {
        try {
            Co\run(function () use ($pm, $preferred) {
                $client = new Swoole\Coroutine\Http2\Client('127.0.0.1', $pm->getFreePort());
                $client->set(['timeout' => 5]);
                Assert::true($client->connect());
                try {
                    foreach (compression_preferred_cases($preferred) as [$encoding, $expected]) {
                        $request = new Swoole\Http2\Request;
                        $request->headers = ['Host' => '127.0.0.1'];
                        if ($encoding !== null) {
                            $request->headers['Accept-Encoding'] = $encoding;
                        }
                        Assert::assert($client->send($request));
                        $response = $client->recv();
                        Assert::assert($response);
                        Assert::same($response->statusCode, 200);
                        Assert::same($response->headers['content-encoding'] ?? null, $expected);
                        // The HTTP/2 client automatically decodes gzip, but not the other codings.
                        if ($expected === 'deflate') {
                            Assert::same(gzuncompress($response->data), compression_preferred_body());
                        } elseif ($expected === null || $expected === 'gzip') {
                            Assert::same($response->data, compression_preferred_body());
                        }
                    }
                } finally {
                    $client->close();
                }
            });
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = function () use ($pm, $preferred) {
        $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
        $server->set([
            'worker_num' => 1,
            'log_file' => DEV_NULL,
            'open_http2_protocol' => true,
            'http_compression' => true,
            'http_compression_min_length' => 128,
            'http_compression_preferred' => constant('SWOOLE_HTTP_COMPRESS_' . strtoupper($preferred)),
        ]);
        $server->on('workerStart', fn () => $pm->wakeup());
        $server->on('request', fn ($request, $response) => $response->end(compression_preferred_body()));
        $server->start();
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
