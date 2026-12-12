--TEST--
swoole_client_coro: verify trusted and untrusted local TLS certificates
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_no_ssl();
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Client;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

Coroutine::set(['log_level' => SWOOLE_LOG_ERROR, 'socket_timeout' => 2]);
Coroutine\run(function () {
    $certDir = __DIR__ . '/../include/ssl_certs';
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->setProtocol([
        'open_ssl' => true,
        'ssl_cert_file' => $certDir . '/server.crt',
        'ssl_key_file' => $certDir . '/server.key',
    ]));
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    $port = $listener->getsockname()['port'];

    Coroutine::create(function () use ($listener) {
        for ($i = 0; $i < 2; $i++) {
            $peer = $listener->accept(2);
            Assert::isInstanceOf($peer, Socket::class);
            $handshake = $peer->sslHandshake();
            if ($i === 0) {
                Assert::true($handshake);
                Assert::same($peer->recvAll(4), 'ping');
                Assert::same($peer->sendAll('pong'), 4);
            }
            // The second client rejects the certificate. TLS versions differ
            // on whether the server finishes its handshake before that alert.
            $peer->close();
        }
        $listener->close();
    });

    $client = new Client(SWOOLE_SOCK_TCP | SWOOLE_SSL);
    Assert::true($client->set([
        'ssl_cafile' => $certDir . '/ca.crt',
        'ssl_verify_peer' => true,
    ]));
    Assert::true($client->connect('127.0.0.1', $port, 2));
    Assert::same($client->send('ping'), 4);
    Assert::same($client->recv(), 'pong');
    $client->close();

    $client = new Client(SWOOLE_SOCK_TCP | SWOOLE_SSL);
    Assert::true($client->set([
        // A different CA must not trust this server's certificate.
        'ssl_cafile' => $certDir . '/ca-cert.pem',
        'ssl_verify_peer' => true,
    ]));
    Assert::false($client->connect('127.0.0.1', $port, 2));
    Assert::same($client->errCode, SWOOLE_ERROR_SSL_VERIFY_FAILED);
});
echo "DONE\n";
?>
--EXPECT--
DONE
