--TEST--
swoole_http_server_coro: compression preference respects qvalues and client exclusions
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
require __DIR__ . '/../include/http_compression_preferred.inc';
skip_if_class_not_exist('Swoole\Coroutine\Http\Server');
skip('HTTP compression support is required', !compression_supported_codings());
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
    foreach (compression_supported_codings() as $preferred) {
        $server = new Server('127.0.0.1', 0);
        $server->set([
            'http_compression' => true,
            'http_compression_min_length' => 128,
            'http_compression_preferred' => constant('SWOOLE_HTTP_COMPRESS_' . strtoupper($preferred)),
        ]);
        $server->handle('/', fn ($request, $response) => $response->end(compression_preferred_body()));
        $cid = Coroutine::create(fn () => Assert::true($server->start()));
        $client = new Client('127.0.0.1', $server->port);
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
