--TEST--
swoole_http2_server: pseudo-header validation applies across HEADERS + CONTINUATION fragments
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_request_trailer.php';

$f = function (string $name, string $value) {
    return http2_trailer_field($name, $value);
};
$authority = "\x01\x09localhost";
$base = $f(':method', 'GET') . "\x86" . $f(':path', '/') . $authority;

// Send one header block split over $parts frames: HEADERS(END_STREAM) then CONTINUATION(END_HEADERS on last).
$send_split = function ($socket, string $block, int $parts) {
    $size = intdiv(strlen($block), $parts);
    $offset = 0;
    for ($i = 0; $i < $parts; $i++) {
        $chunk = $i === $parts - 1 ? substr($block, $offset) : substr($block, $offset, $size);
        $offset += strlen($chunk);
        if ($i === 0) {
            http2_trailer_send($socket, 1, 1, 1, $chunk);
        } else {
            http2_trailer_send($socket, 9, $i === $parts - 1 ? 4 : 0, 1, $chunk);
        }
    }
};

$cases = [
    'valid 2 parts' => [http2_trailer_headers('/', 'GET'), 2, false],
    'valid 3 parts' => [http2_trailer_headers('/', 'GET'), 3, false],
    'missing scheme 2 parts' => [$f(':method', 'GET') . $f(':path', '/') . $authority, 2, true],
    'pseudo after regular 2 parts' => [$base . $f('x-a', 'b') . $f(':path', '/dup'), 2, true],
    'duplicate method 3 parts' => [$f(':method', 'GET') . $f(':method', 'POST') . "\x86" . $f(':path', '/') . $authority, 3, true],
];

foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm, $cases, $send_split) {
        try {
            foreach ($cases as $label => [$block, $parts, $reset]) {
                $socket = http2_trailer_connect($pm->getFreePort());
                try {
                    $send_split($socket, $block, $parts);
                    $response = http2_trailer_response($socket, 1);
                    if ($reset) {
                        Assert::same($response, ['reset' => SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR], $label);
                    } else {
                        Assert::same($response['body'], 'ok', $label);
                    }
                } finally {
                    fclose($socket);
                }
            }
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = function () use ($pm, $mode) {
        http2_trailer_server($pm, $mode, function ($request, $response) {
            $response->end('ok');
        });
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
