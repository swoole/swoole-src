--TEST--
swoole_http_server: preserve gzip level zero and avoid signed overflow
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
skip_if_function_not_exist('gzdecode');
skip_if_function_not_exist('gzcompress');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Assert::setThrowException(true);
$body = str_repeat("compression level boundary regression\n", 128);
foreach ([0, 12, 127, 128, 255, 256, PHP_INT_MAX] as $level) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm, $body, $level) {
        try {
            Co\run(function () use ($pm, $body, $level) {
                $client = new Swoole\Coroutine\Http\Client('127.0.0.1', $pm->getFreePort());
                $client->set(['timeout' => 3, 'body_decompression' => false]);
                try {
                    foreach (['gzip', 'deflate'] as $encoding) {
                        $client->setHeaders(['Accept-Encoding' => $encoding]);
                        Assert::true($client->get('/'));
                        Assert::same($client->statusCode, 200);
                        Assert::same($client->headers['content-encoding'], $encoding);
                        if ($encoding === 'gzip') {
                            Assert::same(gzdecode($client->body), $body);
                            Assert::same(ord($client->body[8]), $level === 0 ? 4 : 0);
                        } else {
                            Assert::same($client->body, gzcompress($body, $level === 0 ? 1 : -1));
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
    $pm->childFunc = function () use ($pm, $level, $body) {
        $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
        $server->set([
            'worker_num' => 1,
            'log_file' => '/dev/null',
            'http_compression' => true,
            'http_compression_level' => $level,
        ]);
        $server->on('workerStart', fn () => $pm->wakeup());
        $server->on('request', fn ($request, $response) => $response->end($body));
        $server->start();
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
