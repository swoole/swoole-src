--TEST--
swoole_http_client_coro: bracket IPv6 literals in Host and proxy authorities
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_no_ipv6();
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

function assertRequestPrefix(Socket $listener, Client $client, string $path, string $expectedPrefix): void
{
    $client->setDefer(true);
    Assert::true($client->get($path));
    $peer = $listener->accept(2);
    Assert::true($peer instanceof Socket);
    try {
        Assert::same($peer->recvAll(strlen($expectedPrefix), 2), $expectedPrefix);
    } finally {
        $peer->close();
        $client->close();
    }
}

Assert::setThrowException(true);
Coroutine\run(function () {
    $direct = new Socket(AF_INET6, SOCK_STREAM, 0);
    Assert::true($direct->bind('::1', 0) && $direct->listen());
    $directPort = $direct->getsockname()['port'];

    $proxy = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($proxy->bind('127.0.0.1', 0) && $proxy->listen());
    $proxyPort = $proxy->getsockname()['port'];

    try {
        foreach ([
            [null, '/direct', "[::1]:{$directPort}"],
            ['[::1]', '/explicit-host', '[::1]'],
            ['[::1]:9000', '/explicit-port', '[::1]:9000'],
        ] as [$header, $path, $expectedHost]) {
            $client = new Client('::1', $directPort);
            $client->set(['timeout' => 2, 'keep_alive' => false]);
            if ($header !== null) {
                $client->setHeaders(['Host' => $header]);
            }
            assertRequestPrefix($direct, $client, $path, "GET {$path} HTTP/1.1\r\nHost: {$expectedHost}\r\n");
        }

        foreach ([
            [8123, null, '/proxy', 'http://[::1]:8123/proxy', '[::1]:8123'],
            [80, null, '/default', 'http://[::1]/default', '[::1]'],
            [80, '[::1]', '/explicit-default', 'http://[::1]/explicit-default', '[::1]'],
            [80, '[::1]:80', '/explicit-80', 'http://[::1]:80/explicit-80', '[::1]:80'],
            [8123, '[::1]', '/explicit-host', 'http://[::1]:8123/explicit-host', '[::1]'],
            [8123, '[::1]:9000', '/explicit-port', 'http://[::1]:9000/explicit-port', '[::1]:9000'],
        ] as [$targetPort, $header, $path, $expectedTarget, $expectedHost]) {
            $client = new Client('::1', $targetPort);
            $client->set([
                'timeout' => 2,
                'keep_alive' => false,
                'http_proxy_host' => '127.0.0.1',
                'http_proxy_port' => $proxyPort,
            ]);
            if ($header !== null) {
                $client->setHeaders(['Host' => $header]);
            }
            assertRequestPrefix($proxy, $client, $path, "GET {$expectedTarget} HTTP/1.1\r\nHost: {$expectedHost}\r\n");
        }
    } finally {
        $direct->close();
        $proxy->close();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
