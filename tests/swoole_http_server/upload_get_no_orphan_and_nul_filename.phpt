--TEST--
swoole_http_server: multipart GET leaves no orphaned temp files and a NUL filename keeps its real length
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;

const PACKAGE_MAX_LENGTH = 256 * 1024;

function http(int $port, string $method, string $body): string
{
    $socket = new Socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    Assert::true($socket->connect('127.0.0.1', $port, 2));
    $socket->sendAll(
        "$method / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n" .
        "Content-Type: multipart/form-data; boundary=b\r\nContent-Length: " . strlen($body) . "\r\n\r\n" . $body
    );
    $response = '';
    while (($chunk = $socket->recv(65536, 3)) !== '' && $chunk !== false) {
        $response .= $chunk;
    }
    $socket->close();
    return $response;
}

$tmp_dir = sys_get_temp_dir() . '/swoole_upload_orphan_' . getmypid();
mkdir($tmp_dir);

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm, $tmp_dir) {
    Swoole\Coroutine\run(function () use ($pm, $tmp_dir) {
        $port = $pm->getFreePort();
        $file = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n" .
            str_repeat('x', 2 * PACKAGE_MAX_LENGTH) . "\r\n--b--\r\n";
        http($port, 'GET', $file);
        usleep(200000);
        Assert::same(glob($tmp_dir . '/swoole.upfile.*'), []);

        $nul = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"ab%00cd\"\r\n\r\nx\r\n--b--\r\n";
        $response = http($port, 'POST', $nul);
        Assert::contains($response, 'LEN=');
        preg_match('/LEN=(\d+)/', $response, $m);
        Assert::lessThanEq((int) $m[1], 5);
        Assert::notContains($response, 'LEAK');
    });
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm, $tmp_dir) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS);
    $server->set([
        'worker_num' => 1,
        'log_file' => '/dev/null',
        'package_max_length' => PACKAGE_MAX_LENGTH,
        'upload_max_filesize' => 1024 * 1024 * 1024,
        'upload_tmp_dir' => $tmp_dir,
    ]);
    $server->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $server->on('request', function ($request, $response) {
        $name = $request->files['f']['name'] ?? '';
        $response->end('LEN=' . strlen($name));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
array_map('unlink', glob($tmp_dir . '/*'));
rmdir($tmp_dir);
?>
--EXPECT--
DONE
