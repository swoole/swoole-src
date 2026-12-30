--TEST--
swoole_http2_server: a decoded header block larger than max_header_list_size is refused
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

const HTTP2_HEADERS = 1;
const HTTP2_RST_STREAM = 3;
const HTTP2_ENHANCE_YOUR_CALM = 11;

function http2_frame(int $type, int $flags, int $stream_id, string $payload): string
{
    return substr(pack('N', strlen($payload)), 1) . chr($type) . chr($flags) . pack('N', $stream_id) . $payload;
}

// The first frame of each stream, as [type, payload].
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
    fwrite($client, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" . http2_frame(4, 0, 0, ''));

    // GET, http, /, :authority (not indexed)
    $pseudo = "\x82\x86\x84\x01\x09localhost";
    // "x: <4000 bytes>" enters the dynamic table; each later 0xbe is that whole field again for one byte
    $literal = "\x40\x01x\x7f\xa1\x1e" . str_repeat('a', 4000);
    $end = 0x4 | 0x1; // END_HEADERS | END_STREAM

    // about 40 KB decoded: below the default limit
    fwrite($client, http2_frame(HTTP2_HEADERS, $end, 1, $pseudo . $literal . str_repeat("\xbe", 9)));
    // about 80 KB decoded from a 30-byte block
    fwrite($client, http2_frame(HTTP2_HEADERS, $end, 3, $pseudo . str_repeat("\xbe", 20)));
    // the size is counted per block, and the refused block left the HPACK state usable
    fwrite($client, http2_frame(HTTP2_HEADERS, $end, 5, $pseudo . "\xbe"));

    $frames = http2_read_streams($client, [1, 3, 5]);
    Assert::count($frames, 3);
    Assert::same($frames[1][0], HTTP2_HEADERS);
    Assert::same($frames[3][0], HTTP2_RST_STREAM);
    Assert::same(unpack('N', $frames[3][1])[1], HTTP2_ENHANCE_YOUR_CALM);
    Assert::same($frames[5][0], HTTP2_HEADERS);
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
    ]);
    $http->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function (Swoole\Http\Request $request, Swoole\Http\Response $response) {
        $response->end((string) count((array) $request->header['x']));
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
