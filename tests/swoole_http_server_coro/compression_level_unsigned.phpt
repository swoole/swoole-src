--TEST--
swoole_http_server_coro: preserve gzip level zero and avoid signed overflow
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
skip_if_function_not_exist('gzdecode');
skip_if_function_not_exist('gzcompress');
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Http\Server;
use SwooleTest\Assert;

Assert::setThrowException(true);
Coroutine\run(function () {
    $body = str_repeat("compression level boundary regression\n", 128);
    foreach (['http_compression_level', 'compression_level', 'http_gzip_level'] as $option) {
        foreach ([0, 12, 127, 128, 255, 256, PHP_INT_MAX] as $level) {
            $server = new Server('127.0.0.1', 0);
            $server->set(['http_compression' => true, $option => $level]);
            $server->handle('/', fn ($request, $response) => $response->end($body));
            Coroutine::create(fn () => $server->start());
            $client = new Client('127.0.0.1', $server->port);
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
                $server->shutdown();
            }
        }
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
