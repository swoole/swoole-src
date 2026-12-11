--TEST--
swoole_http_server: a NUL byte in a multipart Content-Type must not stop the server
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;

function exchange(int $port, string $request): string
{
    $socket = new Socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    Assert::true($socket->connect('127.0.0.1', $port, 2));
    Assert::same($socket->sendAll($request), strlen($request));
    $response = (string) $socket->recv(8192, 2);
    $socket->close();
    return $response;
}

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Swoole\Coroutine\run(function () use ($pm) {
        $port = $pm->getFreePort();
        // The boundary scan must stay inside the header block when a NUL precedes the line end.
        foreach (["\0", "\0; boundary=x", "; boundary=x\0"] as $suffix) {
            $response = exchange(
                $port,
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data{$suffix}\r\n" .
                "Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            Assert::notContains($response, 'HTTP/1.1 200 OK');

            $response = exchange($port, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            Assert::contains($response, 'HTTP/1.1 200 OK');
        }
    });
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set(['worker_num' => 1, 'log_file' => '/dev/null']);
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
?>
--EXPECT--
DONE
