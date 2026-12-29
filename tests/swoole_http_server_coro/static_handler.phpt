--TEST--
swoole_http_server_coro: serve static files, byte ranges and directory indexes alongside dynamic routes
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip('coroutine static handler requires Swoole 6.4', SWOOLE_VERSION_ID < 60400);
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Http\Server;
use Swoole\Coroutine\Http2\Client as Http2Client;
use Swoole\Http2\Request as Http2Request;

Assert::setThrowException(true);
$root = tempnam(sys_get_temp_dir(), 'swoole-static-');
unlink($root);
mkdir($root);
mkdir($root . '/assets');
mkdir($root . '/assets/index');
mkdir($root . '/assets/listing');
$large = str_repeat('0123456789', 32768);
$files = [
    '/assets/data.txt' => '0123456789',
    '/assets/empty.txt' => '',
    '/assets/index/index.html' => 'index',
    '/assets/listing/item.txt' => 'item',
    '/assets/large.txt' => $large,
    '/outside.txt' => 'outside the selected location',
];
foreach ($files as $path => $content) {
    file_put_contents($root . $path, $content);
}

try {
    Coroutine\run(function () use ($root, $large) {
        $server = new Server('127.0.0.1', 0);
        $server->set([
            'enable_static_handler' => true,
            'document_root' => $root,
            'static_handler_locations' => ['/assets/'],
            'http_index_files' => ['missing.html', 'index.html'],
            'http_autoindex' => true,
            'url_rewrite_rules' => ['/alias' => '/assets/data.txt'],
        ]);
        $server->handle('/', static fn ($request, $response) => $response->end('dynamic'));
        Coroutine::create(static fn () => $server->start());

        $client = new Client('127.0.0.1', $server->port);
        $client->set(['timeout' => 5]);
        try {
            $fetch = static function (string $path, string $method = 'GET', array $headers = []) use ($client) {
                $client->setMethod($method);
                $client->setHeaders($headers);
                Assert::true($client->execute($path), $client->errMsg);
                return [$client->statusCode, $client->body, $client->headers];
            };
            [$status, $body, $headers] = $fetch('/alias');
            Assert::same($status, 200);
            Assert::same($body, '0123456789');
            Assert::same($headers['accept-ranges'], 'bytes');
            $etag = $headers['etag'];
            $connection = $client->socket;

            [$status, $body, $headers] = $fetch('/assets/data.txt', 'HEAD', ['range' => 'bytes=2-4']);
            Assert::same($status, 206);
            Assert::same($body, '');
            Assert::same($headers['content-length'], '3');
            Assert::same($headers['content-range'], 'bytes 2-4/10');
            Assert::same($client->socket, $connection);

            [$status, $body, $headers] = $fetch('/assets/data.txt', 'GET', ['range' => 'bytes=0-1,4-5']);
            Assert::same($status, 206);
            Assert::same((int) $headers['content-length'], strlen($body));
            Assert::contains($body, "\r\n\r\n01\r\n");
            Assert::contains($body, "\r\n\r\n45\r\n");
            Assert::same($fetch('/assets/data.txt', 'GET', ['if-none-match' => $etag])[0], 304);
            Assert::same($fetch('/assets/data.txt', 'GET', ['range' => 'bytes=20-30'])[0], 416);
            Assert::same($fetch('/assets/empty.txt')[1], '');
            Assert::same($fetch('/assets/index/')[1], 'index');
            [$status, , $headers] = $fetch('/assets/index?source=test');
            Assert::same($status, 301);
            Assert::same($headers['location'], '/assets/index/?source=test');
            Assert::contains($fetch('/assets/listing/')[1], 'item.txt');
            Assert::same($fetch('/assets/missing.txt')[0], 404);
            Assert::same($fetch('/outside.txt')[1], 'dynamic');
            Assert::same($fetch('/assets/data.txt', 'POST')[1], 'dynamic');

            if (class_exists(Http2Client::class)) {
                $http2 = new Http2Client('127.0.0.1', $server->port);
                $http2->set(['timeout' => 5]);
                Assert::true($http2->connect());
                try {
                    $request = new Http2Request;
                    $request->path = '/assets/large.txt';
                    $stream = $http2->send($request);
                    Assert::greaterThan($stream, 0);
                    $response = $http2->recv();
                    Assert::same($response->streamId, $stream);
                    Assert::same($response->statusCode, 200);
                    Assert::same($response->data, $large);

                    $request->path = '/assets/data.txt';
                    $request->method = 'HEAD';
                    $request->headers = ['range' => 'bytes=2-4'];
                    Assert::greaterThan($http2->send($request), 0);
                    $response = $http2->recv();
                    Assert::same($response->statusCode, 206);
                    Assert::same((string) $response->data, '');
                    Assert::same($response->headers['content-length'], '3');
                } finally {
                    $http2->close();
                }
            }
        } finally {
            $client->close();
            $server->shutdown();
        }
    });
} finally {
    foreach ($files as $path => $_) {
        unlink($root . $path);
    }
    rmdir($root . '/assets/index');
    rmdir($root . '/assets/listing');
    rmdir($root . '/assets');
    rmdir($root);
}
echo "DONE\n";
?>
--EXPECT--
DONE
