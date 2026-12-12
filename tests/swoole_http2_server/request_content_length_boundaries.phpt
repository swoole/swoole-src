--TEST--
swoole_http2_server: request length boundaries preserve padding, HPACK and other streams
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_request_trailer.php';

Assert::setThrowException(true);
$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    $cl = static fn(string $value) => http2_trailer_field('content-length', $value);
    $tail = http2_trailer_field('x-check', 'done');
    $cases = [
        'no declaration' => ['headers' => ''],
        'empty DATA' => ['headers' => $cl('0'), 'body' => ''],
        'empty request ends at HEADERS' => ['headers' => $cl('0'), 'body' => '', 'header_end' => true],
        'empty request ends at continued HEADERS' => [
            'headers' => $cl('0'), 'body' => '', 'header_end' => true, 'initial_continued' => true,
        ],
        'short request ends at continued HEADERS' => [
            'body' => '', 'header_end' => true, 'initial_continued' => true, 'reset' => true,
        ],
        'zero exceeded before END_STREAM' => ['headers' => $cl('0'), 'body' => 'x', 'open' => true, 'reset' => true],
        'numerically identical repeats' => ['headers' => $cl('5') . $cl('05')],
        'matching fragmented DATA' => ['chunks' => ['sh', 'ort']],
        'fragmented DATA exceeds declaration' => ['headers' => $cl('4'), 'chunks' => ['sh', 'ort'], 'open' => true, 'reset' => true],
        'padding excluded from matching length' => ['padded' => true],
        'padding cannot make up a short body' => ['headers' => $cl('9'), 'padded' => true, 'reset' => true],
        'matching body ends at trailers' => ['trailer' => $tail],
        'short body ends at trailers' => ['headers' => $cl('17'), 'trailer' => $tail, 'reset' => true],
        'matching body ends at CONTINUATION' => ['trailer' => $tail, 'continued' => true],
        'short body ends at CONTINUATION' => ['headers' => $cl('17'), 'trailer' => $tail, 'continued' => true, 'reset' => true],
        'trailer cannot introduce a length declaration' => [
            'headers' => '', 'trailer' => $cl('17'), 'trailer_fields' => ['content-length' => '17'], 'initial_length' => null,
        ],
        'matching trailer length stays separate' => [
            'trailer' => $cl('5'), 'trailer_fields' => ['content-length' => '5'], 'initial_length' => '5',
        ],
        'conflicting trailer cannot replace initial length' => [
            'trailer' => $cl('17'), 'trailer_fields' => ['content-length' => '17'], 'initial_length' => '5',
        ],
        'trailer cannot repair a short declared body' => [
            'headers' => $cl('17'), 'trailer' => $cl('5'), 'continued' => true, 'reset' => true,
        ],
    ];
    try {
        foreach ($cases as $label => $case) {
            $socket = http2_trailer_connect($pm->getFreePort());
            try {
                $body = $case['body'] ?? 'short';
                $trailer = $case['trailer'] ?? null;
                $headerEnd = $case['header_end'] ?? false;
                $headers = http2_trailer_headers() . ($case['headers'] ?? $cl('5'));
                if ($case['initial_continued'] ?? false) {
                    http2_trailer_send($socket, 1, $headerEnd ? 1 : 0, 1, substr($headers, 0, -1));
                    http2_trailer_send($socket, 9, 4, 1, substr($headers, -1));
                } else {
                    http2_trailer_send($socket, 1, $headerEnd ? 5 : 4, 1, $headers);
                }
                if (!$headerEnd) {
                    $flags = $trailer !== null || ($case['open'] ?? false) ? 0 : 1;
                    $payload = $body;
                    if ($case['padded'] ?? false) {
                        $flags |= 8;
                        $payload = "\x03" . $body . "\0\0\0";
                    }
                    $chunks = $case['chunks'] ?? [$payload];
                    foreach ($chunks as $index => $chunk) {
                        http2_trailer_send($socket, 0, $index === count($chunks) - 1 ? $flags : 0, 1, $chunk);
                    }
                    if ($trailer !== null) {
                        if ($case['continued'] ?? false) {
                            http2_trailer_send($socket, 1, 1, 1, substr($trailer, 0, 3));
                            http2_trailer_send($socket, 9, 4, 1, substr($trailer, 3));
                        } else {
                            http2_trailer_send($socket, 1, 5, 1, $trailer);
                        }
                    }
                }
                $response = http2_trailer_response($socket, 1);
                if ($case['reset'] ?? false) {
                    Assert::same($response, ['reset' => SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR], $label);
                } else {
                    $data = json_decode($response['body'], true);
                    Assert::same($data['body'], $body, $label);
                    if ($trailer !== null) {
                        Assert::same($data['trailer'], $case['trailer_fields'] ?? ['x-check' => 'done'], $label);
                    }
                    if (array_key_exists('initial_length', $case)) {
                        Assert::same($data['initial_length'], $case['initial_length'], $label);
                    }
                }
            } finally {
                fclose($socket);
            }
        }

        $socket = http2_trailer_connect($pm->getFreePort());
        try {
            // Keep another request open while a fragmented, conflicting declaration is rejected.
            http2_trailer_send($socket, 1, 4, 1, http2_trailer_headers() . $cl('2'));
            $invalid = http2_trailer_headers() . $cl('5') . $cl('17')
                . http2_trailer_field('x-dynamic', 'retained', true);
            http2_trailer_send($socket, 1, 1, 3, substr($invalid, 0, -3));
            http2_trailer_send($socket, 9, 4, 3, substr($invalid, -3));
            Assert::same(http2_trailer_response($socket, 3), ['reset' => SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR]);
            http2_trailer_send($socket, 0, 1, 1, 'OK');
            Assert::same(json_decode(http2_trailer_response($socket, 1)['body'], true)['body'], 'OK');

            // Index 62 was inserted AFTER the bad field. The full HPACK block must have been decoded.
            http2_trailer_send($socket, 1, 4, 5, http2_trailer_headers() . $cl('2') . "\xbe");
            http2_trailer_send($socket, 0, 1, 5, 'OK');
            $data = json_decode(http2_trailer_response($socket, 5)['body'], true);
            Assert::same([$data['body'], $data['dynamic']], ['OK', 'retained']);
        } finally {
            fclose($socket);
        }

        Co\run(function () use ($pm) {
            $client = new Swoole\Coroutine\Http2\Client('127.0.0.1', $pm->getFreePort());
            Assert::true($client->connect());
            $request = new Swoole\Http2\Request;
            $request->method = 'POST';
            $request->headers = ['content-length' => '65536'];
            $request->data = str_repeat('x', 65536);
            Assert::greaterThan($client->send($request), 0);
            $response = $client->recv(2);
            Assert::same($response->statusCode, 200);
            Assert::same(json_decode($response->data, true)['body'], $request->data);

            $request = new Swoole\Http2\Request;
            $request->method = 'POST';
            $request->headers = ['content-length' => '65537'];
            Assert::greaterThan($client->send($request), 0);
            Assert::same($client->recv(2)->statusCode, 413);
            $client->close();
        });
    } finally {
        $pm->kill();
    }
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    http2_trailer_server($pm, SWOOLE_BASE, static function ($request, $response) {
        $response->end(json_encode([
            'body' => (string) $request->rawContent(),
            'trailer' => $request->trailer,
            'initial_length' => $request->header['content-length'] ?? null,
            'dynamic' => $request->header['x-dynamic'] ?? null,
        ]));
    }, ['package_max_length' => 65536]);
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
