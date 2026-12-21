--TEST--
swoole_http2_server: authority takes precedence over host without bypassing host validation
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_request_trailer.php';

$base = http2_trailer_field(':method', 'GET') . "\x86" . http2_trailer_field(':path', '/');
$authority = http2_trailer_field(':authority', 'primary.example:8080');
$host = http2_trailer_field('host', 'other.example:9090');
$cases = [
    'authority only' => [$base . $authority, 'primary.example:8080'],
    'host only' => [$base . $host, 'other.example:9090'],
    'matching host' => [
        $base . $authority . http2_trailer_field('host', 'primary.example:8080'),
        'primary.example:8080',
    ],
    'different host' => [$base . $authority . $host, 'primary.example:8080'],
    'authority first' => [$authority . $base . $host, 'primary.example:8080'],
    'empty host' => [$base . http2_trailer_field('host', ''), null],
    'empty host with authority' => [$base . $authority . http2_trailer_field('host', ''), null],
    'duplicate host' => [$base . $host . $host, null],
    'duplicate host with authority' => [$base . $authority . $host . $host, null],
    'authority after host' => [$base . $host . $authority, null],
    'method after ignored host' => [
        "\x86" . http2_trailer_field(':path', '/') . $authority . $host
            . http2_trailer_field(':method', 'GET'),
        null,
    ],
];

foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm, $cases) {
        try {
            foreach ($cases as $label => [$block, $expectedHost]) {
                foreach ([false, true] as $fragmented) {
                    $socket = http2_trailer_connect($pm->getFreePort());
                    try {
                        if ($fragmented) {
                            // Split inside Host when present, otherwise inside the first literal name.
                            $hostOffset = strpos($block, 'host');
                            $split = $hostOffset === false ? 3 : $hostOffset + 2;
                            http2_trailer_send($socket, 1, 1, 1, substr($block, 0, $split));
                            http2_trailer_send($socket, 9, 4, 1, substr($block, $split));
                        } else {
                            http2_trailer_send($socket, 1, 5, 1, $block);
                        }
                        $response = http2_trailer_response($socket, 1);
                        if ($expectedHost === null) {
                            Assert::same($response, ['reset' => SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR], $label);
                        } else {
                            Assert::true(isset($response['headers']), $label);
                            Assert::same($response['body'], $expectedHost, $label);
                        }
                    } finally {
                        fclose($socket);
                    }
                }
            }
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = function () use ($pm, $mode) {
        http2_trailer_server($pm, $mode, function ($request, $response) {
            $response->end($request->header['host']);
        });
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
