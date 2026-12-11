--TEST--
swoole_http_server: multipart parts without headers or data count toward package_max_length
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;

const PACKAGE_MAX_LENGTH = 2 * 1024 * 1024;

foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm) {
        Swoole\Coroutine\run(function () use ($pm) {
            $socket = new Socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
            Assert::true($socket->connect('127.0.0.1', $pm->getFreePort(), 2));
            $socket->sendAll(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=b\r\n" .
                'Content-Length: ' . (64 * PACKAGE_MAX_LENGTH) . "\r\n\r\n--b\r\n"
            );

            // The body never ends: the server must reject it shortly after the rebuilt request exceeds the limit.
            $part = "\r\n\r\n--b\r\n";
            $chunk = str_repeat($part, intdiv(65536, strlen($part)));
            $response = '';
            for ($sent = 0; $sent < 4 * PACKAGE_MAX_LENGTH && $response === ''; $sent += strlen($chunk)) {
                if ($socket->sendAll($chunk) !== strlen($chunk)) {
                    break;
                }
                if ($sent >= PACKAGE_MAX_LENGTH - 4 * strlen($chunk)) {
                    $response = (string) $socket->recv(8192, 0.2);
                }
            }
            if ($response === '') {
                $response = (string) $socket->recv(8192, 2);
            }
            Assert::contains($response, 'HTTP/1.1 413 Request Entity Too Large');
            $socket->close();
        });
        $pm->kill();
        echo "DONE\n";
    };
    $pm->childFunc = function () use ($pm, $mode) {
        $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), $mode);
        $server->set([
            'worker_num' => 1,
            'log_file' => '/dev/null',
            'package_max_length' => PACKAGE_MAX_LENGTH,
            'upload_max_filesize' => 1024 * 1024,
        ]);
        $server->on('workerStart', function () use ($pm) {
            $pm->wakeup();
        });
        $server->on('request', function ($request, $response) {
            $response->end('OK');
        });
        $server->start();
    };
    $pm->childFirst();
    $pm->run();
}
?>
--EXPECT--
DONE
DONE
