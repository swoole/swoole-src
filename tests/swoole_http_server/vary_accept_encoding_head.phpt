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

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    $url = 'http://127.0.0.1:' . $pm->getFreePort();

    $request = function (string $method, string $path, ?string $encoding) use ($url): array {
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $url . $path);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, 1);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        if ($method === 'HEAD') {
            curl_setopt($ch, CURLOPT_NOBODY, true);
        }
        $headers = [];
        curl_setopt($ch, CURLOPT_HEADERFUNCTION, function ($ch, $line) use (&$headers) {
            if (stripos($line, 'vary:') === 0) {
                $headers['vary'][] = trim(substr($line, 5));
            } elseif (stripos($line, 'content-encoding:') === 0) {
                $headers['content-encoding'] = trim(substr($line, 17));
            }
            return strlen($line);
        });
        if ($encoding !== null) {
            curl_setopt($ch, CURLOPT_HTTPHEADER, ["Accept-Encoding: {$encoding}"]);
        }
        curl_exec($ch);
        curl_close($ch);
        return $headers;
    };

    $tokens = function (array $headers): array {
        return array_map('trim', explode(',', strtolower(implode(',', $headers['vary'] ?? []))));
    };

    // GET and HEAD advertise the negotiated representation identically.
    $get = $request('GET', '/', 'gzip');
    Assert::same($get['content-encoding'] ?? null, 'gzip');
    Assert::same($tokens($get), ['accept-encoding']);

    // HEAD mirrors the GET representation it describes, including its encoding.
    $head = $request('HEAD', '/', 'gzip');
    Assert::same($head['content-encoding'] ?? null, 'gzip');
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
    Assert::same($custom['content-encoding'] ?? null, 'gzip');
    Assert::false(isset($custom['vary']));

    // The application Vary field is preserved and Accept-Encoding is added as a separate field line.
    $vary = $request('GET', '/vary', 'gzip');
    Assert::true(in_array('origin', $tokens($vary), true));
    Assert::same(count(array_keys($tokens($vary), 'accept-encoding')), 1);

    // "*" is a complete Vary value and is never combined with Accept-Encoding.
    $wildcard = $request('GET', '/wildcard', 'gzip');
    Assert::same($tokens($wildcard), ['*']);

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

    $pm->kill();
};
$pm->childFunc = function () use ($pm) {
    $http = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE, SWOOLE_SOCK_TCP);
    $http->set([
        'log_file' => '/dev/null',
        'http_compression' => true,
        'http_compression_types' => ['text/html'],
    ]);
    $http->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function ($request, $response) {
        $uri = $request->server['request_uri'];
        if ($uri === '/custom') {
            $body = str_repeat('swoole vary ', 64);
            $response->header('Content-Encoding', 'gzip');
            $response->end(gzencode($body));
        } elseif ($uri === '/vary') {
            $response->header('Vary', 'Origin');
            $response->end(str_repeat('swoole vary ', 64));
        } elseif ($uri === '/raw') {
            $response->header('Vary', 'Origin');
            $response->header('Content-Type', 'text/raw');
            $response->end(str_repeat('swoole vary ', 64));
        } elseif ($uri === '/head-empty') {
            $response->end();
        } elseif ($uri === '/wildcard') {
            $response->header('Vary', '*');
            $response->end(str_repeat('swoole vary ', 64));
        } elseif ($uri === '/not-modified') {
            $response->status(304);
            $response->end();
        } elseif ($uri === '/stream') {
            $response->write('swoole ');
            $response->write('stream');
            $response->end();
        } else {
            $response->end(str_repeat('swoole vary ', 64));
        }
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
