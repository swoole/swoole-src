--TEST--
swoole_http_server_coro: validate compression preferences at startup and reset them on restart
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_class_not_exist('Swoole\Coroutine\Http\Server');
skip('HTTP compression support is required',
    !defined('SWOOLE_HAVE_ZLIB') && !defined('SWOOLE_HAVE_BROTLI') && !defined('SWOOLE_HAVE_ZSTD'));
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';
require __DIR__ . '/../include/http_compression_preferred.inc';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Http\Server;
use SwooleTest\Assert;

Assert::setThrowException(true);
Coroutine\run(function () {
    $invalid = [-1, 5, PHP_INT_MIN, PHP_INT_MAX];
    $supported = [];
    foreach ([
        'BR' => ['BROTLI', 3],
        'GZIP' => ['ZLIB', 1],
        'DEFLATE' => ['ZLIB', 2],
        'ZSTD' => ['ZSTD', 4],
    ] as $method => [$feature, $value]) {
        if (defined('SWOOLE_HAVE_' . $feature)) {
            $supported[] = $method;
        } else {
            $invalid[] = $value;
        }
    }
    foreach ($invalid as $value) {
        $server = new Server('127.0.0.1', 0);
        $server->handle('/', fn ($request, $response) => $response->end('OK'));
        Assert::true($server->set(['http_compression_preferred' => $value]));
        // Bound the test if a regression silently accepts the invalid setting.
        $watchdog = Coroutine::create(function () use ($server) {
            Coroutine::sleep(0.01);
            $server->shutdown();
        });
        try {
            $server->start();
            Assert::true(false, 'invalid compression preference must throw at startup');
        } catch (Swoole\Exception $exception) {
            Assert::same($exception->getCode(), SWOOLE_ERROR_INVALID_PARAMS);
            Assert::contains($exception->getMessage(), 'http_compression_preferred');
        } finally {
            Assert::true(Coroutine::join([$watchdog]));
        }
    }

    $default = strtolower($supported[0]);
    $server = new Server('127.0.0.1', 0);
    $server->handle('/', fn ($request, $response) => $response->end(compression_preferred_body()));
    foreach (array_merge($supported, ['NONE']) as $method) {
        Assert::true($server->set([
            'http_compression_preferred' => constant('SWOOLE_HTTP_COMPRESS_' . $method),
        ]));
        $cid = Coroutine::create(fn () => Assert::true($server->start()));
        $client = new Client('127.0.0.1', $server->port);
        $client->set(['timeout' => 5, 'http_compression' => false]);
        $client->setHeaders(['Accept-Encoding' => '*']);
        try {
            Assert::true($client->get('/'));
            Assert::same($client->headers['content-encoding'] ?? null,
                $method === 'NONE' ? $default : strtolower($method));
            Assert::same($client->body, compression_preferred_body());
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
