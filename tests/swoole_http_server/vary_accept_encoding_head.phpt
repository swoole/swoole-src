--TEST--
swoole_http_server: advertise Vary: Accept-Encoding for HEAD and GET
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
skip_if_function_not_exist('gzencode');
skip_if_function_not_exist('curl_init');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/http_vary_fixture.inc';

Assert::setThrowException(true);

$conversions    = new Swoole\Atomic();
$pm             = new ProcessManager();
$pm->parentFunc = function () use ($pm, $conversions) {
    try {
        $request = function (string $method, string $path, ?string $encoding) use ($pm): array {
            return http_vary_headers($pm->getFreePort(), $method, $path, $encoding, false);
        };

        $tokens = function (array $headers): array {
            return array_map('trim', explode(',', strtolower(implode(',', $headers['vary'] ?? []))));
        };

        // GET and HEAD advertise the negotiated representation identically.
        $get = $request('GET', '/', 'gzip');
        Assert::same($get['content-encoding'][0] ?? null, 'gzip');
        Assert::same($tokens($get), ['accept-encoding']);

        // HEAD mirrors the GET representation it describes, including its encoding.
        $head = $request('HEAD', '/', 'gzip');
        Assert::same($head['content-encoding'][0] ?? null, 'gzip');
        Assert::same($tokens($head), ['accept-encoding']);

        // An empty HEAD response has no sent body, so the length check must not drop Vary.
        $head_empty = $request('HEAD', '/head-empty', 'gzip');
        Assert::false(isset($head_empty['content-encoding']));
        Assert::same($tokens($head_empty), ['accept-encoding']);

        // Identity requests share the same cache key.
        foreach (['GET' => '/', 'HEAD' => '/'] as $method => $path) {
            $identity = $request($method, $path, null);
            Assert::same($tokens($identity), ['accept-encoding']);
        }

        // The application owns the representation encoding: no automatic Vary.
        $custom = $request('GET', '/custom', 'gzip');
        Assert::same($custom['content-encoding'][0] ?? null, 'gzip');
        Assert::false(isset($custom['vary']));

        // 304 selects the cached representation and must keep its negotiation metadata.
        $not_modified = $request('GET', '/not-modified', 'gzip');
        Assert::false(isset($not_modified['content-encoding']));
        Assert::same($tokens($not_modified), ['accept-encoding']);

        // A streaming response is never compressed chunk by chunk, so it must not advertise the negotiation.
        $stream = $request('GET', '/stream', 'gzip');
        Assert::false(isset($stream['content-encoding']));
        Assert::false(isset($stream['vary']));

        // A content type outside http_compression_types is never negotiated.
        $raw = $request('GET', '/raw', 'gzip');
        Assert::false(isset($raw['content-encoding']));
        Assert::same($tokens($raw), ['origin']);

        // Identity requests must be filtered by MIME type too.
        $raw_identity = $request('GET', '/raw', null);
        Assert::same($tokens($raw_identity), ['origin']);

        http_vary_assert_fields($pm->getFreePort(), $conversions, false);
    } finally {
        $pm->kill();
    }
};
$pm->childFunc = function () use ($pm, $conversions) {
    $http = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE, SWOOLE_SOCK_TCP);
    $http->set([
        'worker_num'             => 1,
        'log_file'               => '/dev/null',
        'http_compression'       => true,
        'http_compression_types' => ['text/html'],
    ]);
    $http->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function ($request, $response) use ($conversions) {
        http_vary_response($request, $response, $conversions);
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
