--TEST--
swoole_http_client_coro: closing $client->socket mid-body must not leak the response decoder
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('zlib');
skip_if_not_defined('SWOOLE_HAVE_ZLIB');
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

const ROUNDS = 40;

Coroutine\run(function () {
    $server = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($server->bind('127.0.0.1', 0));
    Assert::true($server->listen());
    $port = $server->getsockname()['port'];

    go(function () use ($server) {
        $body = gzencode(str_repeat('a', 4096));
        for ($i = 0; $i < ROUNDS; $i++) {
            $conn = $server->accept();
            $conn->recv();
            // Omit the gzip trailer so the decoder produces data but cannot finish the response.
            $conn->send("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: " . strlen($body) . "\r\n\r\n" .
                substr($body, 0, -8));
            $conn->recv(1.0);
            $conn->close();
        }
    });

    $run = function () use ($port) {
        $client = new Client('127.0.0.1', $port);
        $received = false;
        $client->set([
            'timeout' => 1,
            'write_func' => function (Client $client, string $data) use (&$received) {
                Assert::notSame($data, '');
                $received = true;
                $client->socket->close();
            },
        ]);
        Assert::false($client->get('/'));
        Assert::true($received, 'The decoder must be active before closing the socket');
        unset($client);
    };

    $run();
    $before = memory_get_usage();
    for ($i = 1; $i < ROUNDS; $i++) {
        $run();
    }
    $growth = memory_get_usage() - $before;
    // Each leaked inflate state is tens of KB; the loop must not accumulate them.
    Assert::lessThan($growth, 64 * 1024, "memory grew by {$growth} bytes");
    $server->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
