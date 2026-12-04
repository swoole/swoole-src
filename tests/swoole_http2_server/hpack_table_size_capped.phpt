--TEST--
swoole_http2_server: the peer's SETTINGS_HEADER_TABLE_SIZE cannot enlarge the encoder's dynamic table
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

Assert::setThrowException(true);

// HPACK dynamic table size updates (001xxxxx, 5-bit prefix integer) at the start of a field block.
function hpack_table_size_updates(string $block): array
{
    $updates = [];
    $offset = 0;
    while ($offset < strlen($block) && (ord($block[$offset]) & 0xe0) === 0x20) {
        $value = ord($block[$offset++]) & 0x1f;
        if ($value === 0x1f) {
            $shift = 0;
            do {
                $byte = ord($block[$offset++]);
                $value += ($byte & 0x7f) << $shift;
                $shift += 7;
            } while ($byte & 0x80);
        }
        $updates[] = $value;
    }
    return $updates;
}

function response_header_block($client, int $streamId): string
{
    while (true) {
        $frame = http2_test_read_frame($client);
        Assert::isArray($frame);
        Assert::notSame($frame['type'], SWOOLE_HTTP2_TYPE_GOAWAY);
        if ($frame['type'] === SWOOLE_HTTP2_TYPE_SETTINGS && ($frame['flags'] & 1) === 0) {
            Assert::same(fwrite($client, http2_test_frame(4, 1, 0)), 9);
        }
        if ($frame['type'] === SWOOLE_HTTP2_TYPE_HEADERS && $frame['streamId'] === $streamId) {
            Assert::same($frame['flags'] & 0x28, 0, 'unexpected PADDED/PRIORITY flags');
            return $frame['payload'];
        }
    }
}

foreach ([SWOOLE_BASE, 'coroutine'] as $mode) {
    $pm = new ProcessManager();
    $pm->parentFunc = static function () use ($pm) {
        try {
            $client = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort(), $errno, $error, 2);
            Assert::resource($client);
            stream_set_timeout($client, 2);
            $request = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                . http2_test_frame(4, 0, 0, pack('nN', 1, 0xffffffff))
                . http2_test_request_headers(1, '/');
            Assert::same(fwrite($client, $request), strlen($request));
            $first = hpack_table_size_updates(response_header_block($client, 1));
            // A changed peer limit makes nghttp2 announce its new table size in the next block.
            $request = http2_test_frame(4, 0, 0, pack('nN', 1, 0xfffffffe)) . http2_test_request_headers(3, '/');
            Assert::same(fwrite($client, $request), strlen($request));
            $second = hpack_table_size_updates(response_header_block($client, 3));
            foreach (array_merge($first, $second) as $size) {
                Assert::lessThanEq($size, 4096, "encoder table grew to {$size}");
            }
            fclose($client);
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = static function () use ($pm, $mode) {
        http2_flow_server($pm, $mode, static function ($request, $response) {
            $response->header('x-request-id', uniqid());
            Assert::true($response->end('ok'));
        });
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
