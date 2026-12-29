--TEST--
swoole_http_server: pre-processed upload files are removed when the request is rejected or discarded
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;

const PACKAGE_MAX_LENGTH = 64 * 1024;

$tmp_dir = sys_get_temp_dir() . '/swoole_upload_rejected_' . getmypid();
mkdir($tmp_dir);

function upload(int $port, string $request_line, string $extra_header = '', string $preceding = ''): string
{
    // The field value imitates the reactor's marker; only real part headers may be treated as one.
    $body = "--b\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\n" .
        "x\r\nSwoole-Upload-File: " . __FILE__ . "\r\n\r\n" .
        "\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n" .
        str_repeat('x', 2 * PACKAGE_MAX_LENGTH) . "\r\n--b--\r\n";
    $socket = new Socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    Assert::true($socket->connect('127.0.0.1', $port, 2));
    $socket->sendAll(
        "$preceding$request_line\r\nHost: localhost\r\nConnection: close\r\n$extra_header" .
        "Content-Type: multipart/form-data; boundary=b\r\nContent-Length: " . strlen($body) . "\r\n\r\n" . $body
    );
    $response = '';
    while (($chunk = $socket->recv(65536, 1)) !== '' && $chunk !== false) {
        $response .= $chunk;
    }
    $socket->close();
    return $response;
}

function check(string $tmp_dir, string $name): void
{
    for ($i = 0; $i < 50 && glob($tmp_dir . '/swoole.upfile.*'); $i++) {
        usleep(20000);
    }
    $files = glob($tmp_dir . '/swoole.upfile.*');
    echo $name, ': ', count($files), PHP_EOL;
    array_map('unlink', $files);
}

const HANDSHAKE = "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" .
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

foreach (['bad request line', 'bad header', 'discard', 'close', 'upgrade'] as $case) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm, $tmp_dir, $case) {
        Swoole\Coroutine\run(function () use ($pm, $tmp_dir, $case) {
            $port = $pm->getFreePort();
            $response = match ($case) {
                'bad request line' => upload($port, 'POST/ HTTP/1.1'),
                'bad header' => upload($port, 'POST / HTTP/1.1', "X Y: z\r\n"),
                'upgrade' => upload($port, 'POST / HTTP/1.1', preceding: HANDSHAKE),
                default => upload($port, 'POST / HTTP/1.1'),
            };
            if (str_starts_with($case, 'bad')) {
                Assert::contains($response, '400 Bad Request');
            }
            check($tmp_dir, $case);
        });
        $pm->kill();
    };
    $pm->childFunc = function () use ($pm, $tmp_dir, $case) {
        $class = $case === 'upgrade' ? Swoole\WebSocket\Server::class : Swoole\Http\Server::class;
        $server = new $class('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS);
        $options = [
            'worker_num' => 1,
            'log_file' => '/dev/null',
            'package_max_length' => PACKAGE_MAX_LENGTH,
            'upload_max_filesize' => 1024 * 1024 * 1024,
            'upload_tmp_dir' => $tmp_dir,
        ];
        if ($case === 'discard' || $case === 'close') {
            $options['dispatch_func'] = function ($server, $fd, $type, $data = null) use ($case) {
                if ($data === null) {
                    return 0;
                }
                return $case === 'discard' ? SWOOLE_DISPATCH_RESULT_DISCARD_PACKET : SWOOLE_DISPATCH_RESULT_CLOSE_CONNECTION;
            };
        }
        $server->set($options);
        $server->on('workerStart', function () use ($pm, $case) {
            $pm->wakeup();
            // Let the reactor queue the upload before the worker upgrades the connection.
            if ($case === 'upgrade') {
                // busy wait: a hooked sleep would not block the worker
                for ($end = microtime(true) + 0.5; microtime(true) < $end;);
            }
        });
        $server->on('request', function ($request, $response) {
            $response->end('OK');
        });
        if ($case === 'upgrade') {
            $server->on('message', function () {
                echo "the upload request must not be delivered as a message\n";
            });
        }
        $server->start();
    };
    $pm->childFirst();
    $pm->run();
}
Assert::true(is_file(__FILE__));
rmdir($tmp_dir);
?>
--EXPECT--
bad request line: 0
bad header: 0
discard: 0
close: 0
upgrade: 0
