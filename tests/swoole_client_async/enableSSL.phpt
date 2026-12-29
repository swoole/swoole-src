--TEST--
swoole_client_async: enableSSL with a local TLS server
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_no_ssl();
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

Coroutine::set(['socket_timeout' => 2]);
$listener = new Socket(AF_INET, SOCK_STREAM, 0);
Assert::true($listener->setProtocol([
    'open_ssl' => true,
    'ssl_cert_file' => __DIR__ . '/../include/ssl_certs/server.crt',
    'ssl_key_file' => __DIR__ . '/../include/ssl_certs/server.key',
]));
Assert::true($listener->bind('127.0.0.1', 0));
Assert::true($listener->listen());
$port = $listener->getsockname()['port'];
Coroutine::create(function () use ($listener) {
    $peer = $listener->accept(2);
    Assert::isInstanceOf($peer, Socket::class);
    Assert::true($peer->sslHandshake());
    Assert::same($peer->recvAll(4), 'ping');
    Assert::same($peer->sendAll("pong\r\n"), 6);
    $peer->close();
    $listener->close();
});

$cli = new Swoole\Async\Client(SWOOLE_SOCK_TCP);
Assert::true($cli->set(['open_eof_check' => true, 'package_eof' => "\r\n"]));
$cli->on(event: 'connect', callback: function ($cli) {
    Assert::true($cli->isConnected());
    echo "connected\n";
    Assert::true($cli->enableSSL(onSslReady: function ($cli) {
        echo "SSL READY\n";
        Assert::same($cli->send('ping'), 4);
    }));
});
$cli->on('receive', function ($cli, $data) {
    Assert::same($data, "pong\r\n");
    Assert::true($cli->close());
    Assert::false($cli->isConnected());
    echo "DONE\n";
});
$cli->on('error', function ($cli) {
    throw new RuntimeException('Unexpected TLS client error: ' . $cli->errCode);
});
$cli->on('close', function ($cli) {
    echo "SUCCESS\n";
});
Assert::true($cli->connect('127.0.0.1', $port, 2));
Swoole\Event::wait();
?>
--EXPECT--
connected
SSL READY
SUCCESS
DONE
