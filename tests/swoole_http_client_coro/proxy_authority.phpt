--TEST--
swoole_http_client_coro: proxy request targets and Host on a reused connection
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

Assert::setThrowException(true);
Coroutine\run(function () {
    $proxy = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($proxy->bind('127.0.0.1', 0) && $proxy->listen());
    $port = $proxy->getsockname()['port'];
    $response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

    foreach ([
        ['example.test', 80, 'example.test'],
        ['127.0.0.1', 8080, '127.0.0.1:8080'],
    ] as [$host, $targetPort, $implicit]) {
        $client = new Client($host, $targetPort);
        $client->set(['timeout' => 2, 'http_proxy_host' => '127.0.0.1', 'http_proxy_port' => $port]);
        $client->setDefer(true);
        $peer = null;
        foreach ([null, 'override.test:80', 'override.test:9000', null] as $override) {
            $client->setHeaders($override === null ? [] : ['host' => $override]);
            Assert::true($client->get('/path?q=1'));
            if ($peer === null) {
                $peer = $proxy->accept(2);
                Assert::true($peer instanceof Socket);
                $peer->setProtocol(['open_eof_check' => true, 'package_eof' => "\r\n\r\n"]);
            }
            $authority = $override ?? $implicit;
            $prefix = "GET http://{$authority}/path?q=1 HTTP/1.1\r\nHost: {$authority}\r\n";
            Assert::startsWith($peer->recvPacket(2), $prefix);
            Assert::same($peer->sendAll($response, 2), strlen($response));
            Assert::true($client->recv(2));
        }
        $client->close();
        $peer->close();
    }
    $proxy->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
