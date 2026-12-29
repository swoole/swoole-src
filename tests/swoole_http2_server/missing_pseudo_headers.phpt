--TEST--
swoole_http2_server: reset requests without :method or a non-empty :path
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

use Swoole\Coroutine\Socket;

function http2_read_frame(Socket $socket): array
{
    $header = $socket->recvAll(9, 2);
    Assert::same(strlen($header), 9);
    $length = unpack('N', "\0" . substr($header, 0, 3))[1];
    $payload = $length ? $socket->recvAll($length, 2) : '';
    Assert::same(strlen($payload), $length);
    return [ord($header[3]), ord($header[4]), unpack('N', substr($header, 5, 4))[1] & 0x7fffffff, $payload];
}

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Swoole\Coroutine\run(function () use ($pm) {
        $socket = new Socket(AF_INET, SOCK_STREAM, 0);
        Assert::true($socket->connect('127.0.0.1', $pm->getFreePort(), 1));
        // Static table: 0x82 :method GET, 0x84 :path /, 0x86 :scheme http. 0x42/0x04 are literal values for
        // :method and :path; 0x01 is :authority.
        $data = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" . http2_test_frame(4, 0, 0)
            . http2_test_frame(1, 5, 1, "\x82\x86\x01\x09localhost")        // no :path
            . http2_test_frame(1, 5, 3, "\x86\x84")                         // no :method
            . http2_test_frame(1, 5, 5, "\x82\x86\x04\x00")                 // empty :path
            . http2_test_frame(1, 5, 7, "\x42\x07CONNECT\x01\x09localhost") // CONNECT needs no :path
            . http2_test_frame(1, 5, 9, "\x82\x86\x84\x01\x09localhost");
        Assert::same($socket->sendAll($data), strlen($data));

        $resets = [];
        $bodies = [];
        while (count($bodies) < 2) {
            [$type, $flags, $streamId, $payload] = http2_read_frame($socket);
            if ($type === SWOOLE_HTTP2_TYPE_RST_STREAM) {
                $resets[$streamId] = unpack('N', $payload)[1];
            } elseif ($type === SWOOLE_HTTP2_TYPE_DATA) {
                $bodies[$streamId] = ($bodies[$streamId] ?? '') . $payload;
                if (!($flags & 1)) {
                    unset($bodies[$streamId]);
                }
            }
        }
        ksort($resets);
        ksort($bodies);
        Assert::same($resets, [1 => SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR, 3 => SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR, 5 => SWOOLE_HTTP2_ERROR_PROTOCOL_ERROR]);
        Assert::same($bodies, [7 => 'CONNECT -', 9 => 'GET /']);
        $socket->close();
    });

    $pm->kill();
    echo "DONE\n";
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
        $response->end($request->server['request_method'] . ' ' . ($request->server['request_uri'] ?? '-'));
    });
    $http->start();
};

$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE