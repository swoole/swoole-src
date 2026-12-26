--TEST--
swoole_http_server_coro: getData() of a CONNECT request holds only the bytes received
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Server;
use Swoole\Coroutine\Socket;
use Swoole\Http\Request;
use Swoole\Http\Response;

// A CONNECT request ends with its header block, the declared length is not a body.
const REQUEST = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 100000\r\n\r\n";

Coroutine\run(function () {
    $server = new Server('127.0.0.1', 0);
    Coroutine::create(function () use ($server) {
        $server->handle('/', function (Request $request, Response $response) {
            $response->end((string) strlen($request->getData()));
        });
        $server->start();
    });
    Coroutine::sleep(0.001);
    Coroutine::create(function () use ($server) {
        $socket = new Socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
        if (Assert::true($socket->connect('127.0.0.1', $server->port, -1))) {
            Assert::same($socket->sendAll(REQUEST), strlen(REQUEST));
            $response = $socket->recv(8192, 3);
            Assert::contains($response, 'HTTP/1.1 200 OK');
            Assert::same(substr($response, strpos($response, "\r\n\r\n") + 4), (string) strlen(REQUEST));
            $server->shutdown();
            echo "DONE\n";
        }
    });
});
?>
--EXPECT--
DONE
