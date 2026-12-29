--TEST--
swoole_http2_server: validated pseudo-header types populate request fields regardless of order or fragmentation
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_request_trailer.php';

$orders = [
    [':method', ':scheme', ':path', ':authority'],
    [':authority', ':path', ':scheme', ':method'],
    [':scheme', ':method', ':authority', ':path'],
    [':path', ':authority', ':method', ':scheme'],
];

foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm, $orders) {
        try {
            foreach (['GET', 'PATCH', 'get', 'HEAD', 'head', 'HeAd'] as $method) {
                foreach ($orders as $order) {
                    $fields = [
                        ':method' => $method,
                        ':scheme' => 'https',
                        ':path' => '/foo%20bar?alpha=1&beta=two',
                        ':authority' => 'example.test:8443',
                    ];
                    $block = '';
                    foreach ($order as $name) {
                        $block .= http2_trailer_field($name, $fields[$name]);
                    }
                    $block .= http2_trailer_field('te', 'Trailers')
                        . http2_trailer_field('x-test', 'regular');
                    foreach ([false, true] as $fragmented) {
                        $socket = http2_trailer_connect($pm->getFreePort());
                        try {
                            if ($fragmented) {
                                // Split inside the first literal field name.
                                http2_trailer_send($socket, 1, 1, 1, substr($block, 0, 3));
                                http2_trailer_send($socket, 9, 4, 1, substr($block, 3));
                            } else {
                                http2_trailer_send($socket, 1, 5, 1, $block);
                            }
                            $response = http2_trailer_response($socket, 1);
                            Assert::true(isset($response['headers']));
                            // This handler explicitly ends with JSON, including for HEAD.
                            Assert::same(json_decode($response['body'], true), [
                                'method' => $method,
                                'uri' => '/foo%20bar',
                                'path_info' => '/foo bar',
                                'query_string' => 'alpha=1&beta=two',
                                'get' => ['alpha' => '1', 'beta' => 'two'],
                                'host' => 'example.test:8443',
                                'te' => 'Trailers',
                                'regular' => 'regular',
                                'scheme_in_headers' => false,
                            ]);
                        } finally {
                            fclose($socket);
                        }
                    }
                }
            }
            Swoole\Coroutine\run(function () use ($pm) {
                $client = new Swoole\Coroutine\Http2\Client('127.0.0.1', $pm->getFreePort());
                Assert::true($client->connect());
                try {
                    foreach (['HEAD', 'head', 'HeAd', 'GET'] as $method) {
                        $request = new Swoole\Http2\Request();
                        $request->method = $method;
                        $request->path = '/head-empty';
                        Assert::greaterThan($client->send($request), 0);
                        $response = $client->recv();
                        Assert::assert($response);
                        Assert::same($response->headers['x-method'], $method);
                        Assert::same((string) $response->data, '');
                        if ($method === 'HEAD') {
                            Assert::false(isset($response->headers['content-length']));
                        } else {
                            Assert::same($response->headers['content-length'], '0');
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
    $pm->childFunc = function () use ($pm, $mode) {
        http2_trailer_server($pm, $mode, function ($request, $response) {
            if ($request->server['request_uri'] === '/head-empty') {
                $response->header = ['x-method' => $request->server['request_method']];
                $response->end();
                return;
            }
            $response->end(json_encode([
                'method' => $request->server['request_method'],
                'uri' => $request->server['request_uri'],
                'path_info' => $request->server['path_info'],
                'query_string' => $request->server['query_string'],
                'get' => $request->get,
                'host' => $request->header['host'],
                'te' => $request->header['te'],
                'regular' => $request->header['x-test'],
                'scheme_in_headers' => isset($request->header[':scheme']),
            ]));
        });
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
