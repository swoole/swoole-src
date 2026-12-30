--TEST--
swoole_http2_server: max_header_list_size is exact, spans CONTINUATION frames and restarts for trailers
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

const LIMIT = 1024;
const HTTP2_DATA = 0;
const HTTP2_HEADERS = 1;
const HTTP2_RST_STREAM = 3;
const HTTP2_CONTINUATION = 9;
const HTTP2_END_STREAM = 0x1;
const HTTP2_END_HEADERS = 0x4;
const HTTP2_ENHANCE_YOUR_CALM = 11;

function http2_frame(int $type, int $flags, int $stream_id, string $payload = ''): string
{
    return substr(pack('N', strlen($payload)), 1) . chr($type) . chr($flags) . pack('N', $stream_id) . $payload;
}

function hpack_string(string $value): string
{
    $length = strlen($value);
    if ($length < 127) {
        return chr($length) . $value;
    }
    $encoded = "\x7f";
    for ($length -= 127; $length >= 128; $length >>= 7) {
        $encoded .= chr(($length & 0x7f) | 0x80);
    }
    return $encoded . chr($length) . $value;
}

// A literal field that stays out of the dynamic table, so every block is independent.
function hpack_field(string $name, string $value): string
{
    return "\x00" . hpack_string($name) . hpack_string($value);
}

// A request block whose decoded size (name + value + 32 per field) is exactly $size.
function request_block(string $method, int $size): string
{
    $fields = [':method' => $method, ':scheme' => 'http', ':path' => '/', ':authority' => 'localhost'];
    $block = '';
    foreach ($fields as $name => $value) {
        $block .= hpack_field($name, $value);
        $size -= strlen($name) + strlen($value) + 32;
    }
    return $block . hpack_field('x', str_repeat('a', $size - 1 - 32));
}

// The first frame the server sends on each stream, as [type, payload].
function http2_read_streams($client, array $stream_ids): array
{
    $frames = [];
    $buffer = '';
    while (count($frames) < count($stream_ids)) {
        $chunk = fread($client, 65536);
        if ($chunk === false || $chunk === '') {
            break;
        }
        $buffer .= $chunk;
        while (strlen($buffer) >= 9) {
            $length = unpack('N', "\0" . substr($buffer, 0, 3))[1];
            if (strlen($buffer) < 9 + $length) {
                break;
            }
            $stream_id = unpack('N', substr($buffer, 5, 4))[1] & 0x7FFFFFFF;
            if (in_array($stream_id, $stream_ids, true) && !isset($frames[$stream_id])) {
                $frames[$stream_id] = [ord($buffer[3]), substr($buffer, 9, $length)];
            }
            $buffer = substr($buffer, 9 + $length);
        }
    }
    return $frames;
}

$pm = new ProcessManager;
$pm->parentFunc = function ($pid) use ($pm) {
    $client = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort(), $errno, $errstr, 5);
    Assert::notEmpty($client);
    stream_set_timeout($client, 5);
    fwrite($client, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" . http2_frame(4, 0, 0));

    $end = HTTP2_END_HEADERS | HTTP2_END_STREAM;
    // exactly the limit, and one byte over
    fwrite($client, http2_frame(HTTP2_HEADERS, $end, 1, request_block('GET', LIMIT)));
    fwrite($client, http2_frame(HTTP2_HEADERS, $end, 3, request_block('GET', LIMIT + 1)));

    // the same two blocks, each split between HEADERS and CONTINUATION
    foreach ([5 => LIMIT, 7 => LIMIT + 1] as $stream_id => $size) {
        $block = request_block('GET', $size);
        fwrite($client, http2_frame(HTTP2_HEADERS, HTTP2_END_STREAM, $stream_id, substr($block, 0, 500)));
        fwrite($client, http2_frame(HTTP2_CONTINUATION, HTTP2_END_HEADERS, $stream_id, substr($block, 500)));
    }

    // trailers are a block of their own: with the request headers they would be far over the limit
    fwrite($client, http2_frame(HTTP2_HEADERS, HTTP2_END_HEADERS, 9, request_block('POST', LIMIT)));
    fwrite($client, http2_frame(HTTP2_DATA, 0, 9, 'body'));
    fwrite($client, http2_frame(HTTP2_HEADERS, $end, 9, hpack_field('x-trailer', str_repeat('t', LIMIT - 9 - 32))));

    // and they have the same limit
    fwrite($client, http2_frame(HTTP2_HEADERS, HTTP2_END_HEADERS, 11, request_block('POST', LIMIT)));
    fwrite($client, http2_frame(HTTP2_DATA, 0, 11, 'body'));
    fwrite($client, http2_frame(HTTP2_HEADERS, $end, 11, hpack_field('x-trailer', str_repeat('t', LIMIT - 9 - 32 + 1))));

    $frames = http2_read_streams($client, [1, 3, 5, 7, 9, 11]);
    Assert::count($frames, 6);
    foreach ([1, 5, 9] as $stream_id) {
        Assert::same($frames[$stream_id][0], HTTP2_HEADERS, "stream $stream_id");
    }
    foreach ([3, 7, 11] as $stream_id) {
        Assert::same($frames[$stream_id][0], HTTP2_RST_STREAM, "stream $stream_id");
        Assert::same(unpack('N', $frames[$stream_id][1])[1], HTTP2_ENHANCE_YOUR_CALM, "stream $stream_id");
    }
    fclose($client);

    echo "DONE\n";
    $pm->kill();
};
$pm->childFunc = function () use ($pm) {
    $http = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $http->set([
        'worker_num' => 1,
        'log_file' => '/dev/null',
        'open_http2_protocol' => true,
        'http2_max_header_list_size' => LIMIT,
    ]);
    $http->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function (Swoole\Http\Request $request, Swoole\Http\Response $response) {
        $response->end('OK');
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
