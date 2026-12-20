--TEST--
swoole_http_client_coro: reject CR, LF and NUL in request fields before sending any bytes
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

function expectRejected(Client $client, string $path, string $field): void
{
    try {
        $client->execute($path);
        Assert::true(false, "Expected rejection of $field");
    } catch (Client\Exception $e) {
        Assert::same($e->getCode(), SWOOLE_ERROR_INVALID_PARAMS);
    }
}

Assert::setThrowException(true);
Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0) && $listener->listen());
    $port = $listener->getsockname()['port'];
    $proxy = ['http_proxy_host' => '127.0.0.1', 'http_proxy_port' => $port, 'timeout' => 2];

    // A proxy uses the constructor host when there is no explicit Host header.
    $client = new Client("bad\nhost", 80);
    $client->set($proxy);
    $client->setDefer(true);
    expectRejected($client, '/', 'implicit proxy host');
    $client->close();
    $peer = $listener->accept(2);
    Assert::true($peer instanceof Socket);
    Assert::same($peer->recv(2), '');
    $peer->close();

    $cases = [
        'method' => fn (Client $c) => $c->setMethod("GE\rT"),
        'header value' => fn (Client $c) => $c->setHeaders(['X-A' => "a\nb"]),
        'header name' => fn (Client $c) => $c->setHeaders(["X-\rB" => 'v']),
        'header nul' => fn (Client $c) => $c->setHeaders(['X-C' => "a\0b"]),
        'cookie name' => fn (Client $c) => $c->setCookies(["k\r\n" => 'v']),
        'multipart name' => fn (Client $c) => $c->addData('d', "a\nb"),
        'multipart type' => fn (Client $c) => $c->addData('d', 'n', "text/\rplain", 'f'),
        'multipart filename' => function (Client $c) {
            $c->addData('first', 'one', 'text/plain', 'first.txt');
            $c->addData('second', 'two', 'text/plain', "bad\nfile");
        },
        'multipart field' => function (Client $c) {
            $c->addData('d', 'n');
            $c->setData(["k\r" => 'v']);
        },
    ];

    foreach ([false, true] as $proxied) {
        $client = new Client('127.0.0.1', $proxied ? 8080 : $port);
        $client->set($proxied ? $proxy : ['timeout' => 2]);
        $client->setDefer(true);
        $client->setHeaders(['Host' => "bad\0host"]);
        expectRejected($client, '/', 'Host');
        $peer = $listener->accept(2);
        Assert::true($peer instanceof Socket);
        $peer->setProtocol(['open_eof_check' => true, 'package_eof' => "\r\n\r\n"]);
        $client->setHeaders([]);
        expectRejected($client, "/bad\npath", 'path');

        foreach ($cases as $name => $prepare) {
            $prepare($client);
            expectRejected($client, '/', $name);
            $client->setMethod('GET');
            $client->setHeaders([]);
            $client->setCookies([]);
            $client->requestBody = null;
            $client->uploadFiles = null;
        }

        // Even a partial upload would precede this GET on the original connection.
        if ($proxied) {
            $client->setHeaders(['host' => 'example.test:9000']);
        }
        Assert::true($client->get('/clean'));
        $request = $peer->recvPacket(2);
        $target = $proxied ? 'http://example.test:9000/clean' : '/clean';
        $host = $proxied ? 'example.test:9000' : "127.0.0.1:$port";
        Assert::startsWith($request, "GET $target HTTP/1.1\r\nHost: $host\r\n");
        $response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        Assert::same($peer->sendAll($response, 2), strlen($response));
        Assert::true($client->recv(2));
        Assert::same($client->body, 'ok');
        $client->close();
        $peer->close();
    }
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
