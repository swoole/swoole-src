--TEST--
swoole_http_client_coro: omit empty Cookie header and trailing separator
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

function cookieLines(string $request): array
{
    Assert::endsWith($request, "\r\n\r\n");
    $lines = explode("\r\n", substr($request, 0, -4));
    array_shift($lines);
    return array_values(array_filter(
        $lines,
        static fn(string $line): bool => stripos($line, 'cookie:') === 0
    ));
}

function exchange(Client $client, Socket $peer, string $path, array $expectedCookies): void
{
    Assert::true($client->get($path));
    $request = $peer->recvPacket(2);
    Assert::notEmpty($request);
    Assert::same(cookieLines($request), $expectedCookies);
    $response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    Assert::same($peer->sendAll($response, 2), strlen($response));
    Assert::true($client->recv(2));
    Assert::same($client->statusCode, 200);
}

Assert::setThrowException(true);
Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0) && $listener->listen());

    $client = new Client('127.0.0.1', $listener->getsockname()['port']);
    $client->set(['timeout' => 2, 'keep_alive' => true]);
    $client->setDefer(true);
    $peer = null;
    try {
        Assert::true($client->get('/seed'));
        $peer = $listener->accept(2);
        Assert::true($peer instanceof Socket);
        $peer->setProtocol(['open_eof_check' => true, 'package_eof' => "\r\n\r\n"]);
        $request = $peer->recvPacket(2);
        Assert::notEmpty($request);
        Assert::same(cookieLines($request), []);
        $response = "HTTP/1.1 200 OK\r\nSet-Cookie: session=abc\r\nContent-Length: 2\r\n\r\nok";
        Assert::same($peer->sendAll($response, 2), strlen($response));
        Assert::true($client->recv(2));
        Assert::same($client->getCookies(), ['session' => 'abc']);

        $client->setCookies([]);
        exchange($client, $peer, '/cleared', []);

        $client->setHeaders(['Cookie' => 'manual=1']);
        $client->setCookies([]);
        exchange($client, $peer, '/explicit', ['Cookie: manual=1']);

        $client->setHeaders([]);
        $client->setCookies(['cleared' => null, 'empty' => '', 0 => 'ignored']);
        exchange($client, $peer, '/all-skipped', []);

        $client->setCookies(['a' => '1', 'b' => null]);
        exchange($client, $peer, '/trailing-skipped', ['Cookie: a=1']);

        $client->setCookies(['a' => '1', 'skipped' => null, 'b' => '2']);
        exchange($client, $peer, '/multiple', ['Cookie: a=1; b=2']);
    } finally {
        $client->close();
        $peer?->close();
        $listener->close();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
