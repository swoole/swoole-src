--TEST--
swoole_http_server: Request::create clamps compression levels before signed conversion
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
skip_if_function_not_exist('gzdecode');
skip_if_function_not_exist('gzuncompress');
skip_if_function_not_exist('gzcompress');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Server;
use Swoole\Http\Request;
use Swoole\Http\Response;

Assert::setThrowException(true);
Coroutine\run(function () {
    $body = str_repeat("compression level boundary regression\n", 128);
    $server = new Server('127.0.0.1', 0);
    $server->handle(function ($connection) use ($body) {
        $raw = '';
        while (strpos($raw, "\r\n\r\n") === false) {
            $data = $connection->recv();
            Assert::notEmpty($data);
            $raw .= $data;
        }
        Assert::same(preg_match('/X-Compression-Level: (-?\d+)\r\n/', $raw, $matches), 1);
        $request = Request::create(['compression_level' => (int) $matches[1]]);
        Assert::same($request->parse($raw), strlen($raw));
        $response = Response::create([$connection->exportSocket(), $request]);
        Assert::true($response->end($body));
    });
    Coroutine::create(fn () => $server->start());
    $client = new Client('127.0.0.1', $server->port);
    $client->set(['timeout' => 3, 'keep_alive' => false, 'body_decompression' => false]);
    try {
        foreach ([PHP_INT_MIN, -256, -1, 0, 1, 6, 9, 12, 127, 128, 255, 256, PHP_INT_MAX] as $level) {
            $effectiveLevel = $level <= 0 || $level > 9 ? -1 : $level;
            foreach (['gzip', 'deflate'] as $encoding) {
                $client->setHeaders([
                    'Accept-Encoding' => $encoding,
                    'X-Compression-Level' => (string) $level,
                ]);
                Assert::true($client->get('/'));
                Assert::same($client->statusCode, 200);
                Assert::same($client->headers['content-encoding'], $encoding);
                if ($encoding === 'gzip') {
                    Assert::same(gzdecode($client->body), $body);
                    // XFL distinguishes the default level from levels 1 and 9.
                    Assert::same(ord($client->body[8]), $effectiveLevel === 9 ? 2 : ($effectiveLevel === 1 ? 4 : 0));
                } else {
                    Assert::same(gzuncompress($client->body), $body);
                    Assert::same($client->body, gzcompress($body, $effectiveLevel));
                }
            }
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
