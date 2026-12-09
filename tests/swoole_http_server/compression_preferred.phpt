--TEST--
swoole_http_server: compression preference breaks qvalue ties without overriding client exclusions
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
                $client = new Swoole\Coroutine\Http\Client('127.0.0.1', $pm->getFreePort());
                $client->set(['timeout' => 5, 'http_compression' => false]);
                try {
                    foreach (compression_preferred_cases($preferred) as [$encoding, $expected]) {
                        $client->setHeaders($encoding === null ? [] : ['Accept-Encoding' => $encoding]);
                        Assert::true($client->get('/'));
                        Assert::same($client->headers['content-encoding'] ?? null, $expected);
                        Assert::same($client->body, compression_preferred_body());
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
