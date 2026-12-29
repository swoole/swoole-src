--TEST--
swoole_http2_client_coro: bracket IPv6 literals in generated authority
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_no_ipv6();
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Server;
use Swoole\Coroutine\Http2\Client;
use Swoole\Coroutine\Socket;
use Swoole\Http2\Request;
use SwooleTest\Assert;

function relay(Socket $from, Socket $to): void
{
    while (true) {
        $data = $from->recv(65536, 2);
        if ($data === '' || $data === false) {
            break;
        }
        if ($to->sendAll($data, 2) !== strlen($data)) {
            break;
        }
    }
    $to->close();
}

Assert::setThrowException(true);
Coroutine\run(function () {
    $server = new Server('::1', 0);
    $server->handle('/', static function ($request, $response): void {
        $response->end($request->header['host']);
    });
    go(static fn() => $server->start());

    $proxy = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($proxy->bind('127.0.0.1', 0) && $proxy->listen());
    $proxyPort = $proxy->getsockname()['port'];

    try {
        $direct = new Client('::1', $server->port);
        try {
            Assert::true($direct->connect());
            foreach ([
                [null, "[::1]:{$server->port}"],
                ['[::1]', '[::1]'],
                ['[::1]:9000', '[::1]:9000'],
                [null, "[::1]:{$server->port}"],
            ] as [$host, $expected]) {
                $request = new Request();
                if ($host !== null) {
                    $request->headers = ['Host' => $host];
                }
                Assert::greaterThan($direct->send($request), 0);
                $response = $direct->recv(2);
                Assert::same([$response->statusCode, $response->data], [200, $expected]);
            }
        } finally {
            $direct->close();
        }

        $proxyCid = Coroutine::create(static function () use ($proxy, $server): void {
            $peer = $proxy->accept(2);
            Assert::true($peer instanceof Socket);
            $connectRequest = '';
            while (!str_contains($connectRequest, "\r\n\r\n")) {
                $chunk = $peer->recv(4096, 2);
                Assert::notEmpty($chunk);
                $connectRequest .= $chunk;
            }
            Assert::startsWith($connectRequest, "CONNECT [::1]:80 HTTP/1.1\r\nHost: [::1]:80\r\n");
            $upstream = new Socket(AF_INET6, SOCK_STREAM, 0);
            Assert::true($upstream->connect('::1', $server->port, 2));
            $established = "HTTP/1.1 200 Connection established\r\n\r\n";
            Assert::same($peer->sendAll($established, 2), strlen($established));
            $down = Coroutine::create(static fn() => relay($upstream, $peer));
            relay($peer, $upstream);
            Coroutine::join([$down]);
        });

        $proxied = new Client('::1', 80, false);
        $proxied->set([
            'timeout' => 2,
            'http_proxy_host' => '127.0.0.1',
            'http_proxy_port' => $proxyPort,
        ]);
        try {
            Assert::true($proxied->connect());
            Assert::greaterThan($proxied->send(new Request()), 0);
            $response = $proxied->recv(2);
            Assert::same([$response->statusCode, $response->data], [200, '[::1]']);
        } finally {
            $proxied->close();
        }
        Coroutine::join([$proxyCid]);
    } finally {
        $proxy->close();
        $server->shutdown();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
