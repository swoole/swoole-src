--TEST--
swoole_http2_server: keep the HPACK initial size at 4 KiB and cap peer-negotiated growth at 64 KiB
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
                Assert::lessThan($offset, strlen($block), 'truncated HPACK table size update');
                $byte = ord($block[$offset++]);
                $value += ($byte & 0x7f) << $shift;
                $shift += 7;
            } while ($byte & 0x80);
        }
        $updates[] = $value;
    }
    return $updates;
}

function response_table_size_updates($client, int $streamId): array
{
    $blocks = [];
    $body = '';
    do {
        $frame = http2_test_read_frame($client);
        Assert::isArray($frame);
        Assert::notSame($frame['type'], SWOOLE_HTTP2_TYPE_GOAWAY);
        Assert::notSame($frame['type'], SWOOLE_HTTP2_TYPE_RST_STREAM);
        if ($frame['type'] === SWOOLE_HTTP2_TYPE_SETTINGS && ($frame['flags'] & 1) === 0) {
            Assert::same(fwrite($client, http2_test_frame(4, 1, 0)), 9);
        }
        if ($frame['streamId'] !== $streamId) {
            continue;
        }
        if ($frame['type'] === SWOOLE_HTTP2_TYPE_HEADERS) {
            Assert::same($frame['flags'] & 0x28, 0, 'unexpected PADDED/PRIORITY flags');
            Assert::same($frame['flags'] & 4, 4, 'expected END_HEADERS');
            $blocks[] = hpack_table_size_updates($frame['payload']);
        } elseif ($frame['type'] === SWOOLE_HTTP2_TYPE_DATA) {
            $body .= $frame['payload'];
        }
    } while ($frame['streamId'] !== $streamId || ($frame['flags'] & 1) === 0);
    Assert::same($body, 'ok');
    Assert::count($blocks, 2, 'expected response headers and trailers');
    Assert::same($blocks[1], [], 'trailers must share the already initialized encoder');
    return $blocks[0];
}

foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager();
    $pm->parentFunc = static function () use ($pm) {
        try {
            // null omits HEADER_TABLE_SIZE and must retain the protocol default, independently of the local cap.
            foreach ([null, 4096, 0, 128, 65536, 0xffffffff] as $initialSize) {
                $client = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort(), $errno, $error, 2);
                Assert::resource($client);
                stream_set_timeout($client, 2);
                $settings = $initialSize === null ? '' : pack('nN', 1, $initialSize);
                $request = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                    . http2_test_frame(4, 0, 0, $settings)
                    . http2_test_request_headers(1, '/');
                Assert::same(fwrite($client, $request), strlen($request));
                $expected = ($initialSize === null || $initialSize === 4096) ? [] : [min($initialSize, 65536)];
                Assert::same(response_table_size_updates($client, 1), $expected);

                $previousSize = $initialSize ?? 4096;
                $streamId = 3;
                // Shrinking before/after initialization must not permanently lower the encoder's lifetime cap.
                // Successive oversized peer limits must stay capped, including the maximum wire value.
                foreach ([0, 128, 4096, 65536, 0xffffffff, 0xfffffffe, 128, 0, 65536] as $size) {
                    $request = http2_test_frame(4, 0, 0, pack('nN', 1, $size))
                        . http2_test_request_headers($streamId, '/');
                    Assert::same(fwrite($client, $request), strlen($request));
                    $expected = $size === $previousSize ? [] : [min($size, 65536)];
                    Assert::same(response_table_size_updates($client, $streamId), $expected);
                    $previousSize = $size;
                    $streamId += 2;
                }
                fclose($client);
            }
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = static function () use ($pm, $mode) {
        http2_flow_server($pm, $mode, static function ($request, $response) {
            $response->header('x-request-id', uniqid());
            $response->trailer('x-trailer', 'done');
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
