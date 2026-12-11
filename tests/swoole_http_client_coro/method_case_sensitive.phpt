--TEST--
swoole_http_client_coro: preserve method case and only skip response bodies for HEAD
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use SwooleTest\Assert;

Swoole\Coroutine\run(function () {
    $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    $port = $listener->getsockname()['port'];
    $seen = null;
    go(function () use ($listener, &$seen) {
        while ($connection = $listener->accept()) {
            $request = '';
            while (!str_contains($request, "\r\n\r\n")) {
                $chunk = $connection->recv(2);
                Assert::assert(is_string($chunk) && $chunk !== '');
                $request .= $chunk;
            }
            $seen = strstr($request, ' ', true);
            $connection->sendAll("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n"
                . ($seen === 'HEAD' ? '' : 'payload'));
            $connection->close();
        }
    });
    try {
        // Lowercase and mixed-case spellings must not inherit the standard HEAD semantics.
        foreach (['HEAD', 'GET', 'POST', 'head', 'HeAd', 'get', 'post', 'X-CUSTOM'] as $method) {
            $client = new Swoole\Coroutine\Http\Client('127.0.0.1', $port);
            $client->set(['timeout' => 2]);
            $client->setMethod($method);
            Assert::true($client->execute('/'));
            Assert::same($seen, $method);
            Assert::same($client->statusCode, 200);
            Assert::same($client->body, $method === 'HEAD' ? '' : 'payload');
            $client->close();
        }
    } finally {
        $listener->close();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
