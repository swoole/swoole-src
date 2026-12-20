--TEST--
swoole_server/ssl: onConnect sees an optional client certificate only when supplied
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_no_ssl();
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Client;
use Swoole\Server;

$pm = new SwooleTest\ProcessManager;
$pm->parentFunc = function () use ($pm) {
    foreach ([true, false] as $withCert) {
        $client = new Client(SWOOLE_SOCK_TCP | SWOOLE_SSL, SWOOLE_SOCK_SYNC);
        if ($withCert) {
            $client->set([
                'ssl_cert_file' => SSL_FILE_DIR . '/client-cert.pem',
                'ssl_key_file' => SSL_FILE_DIR . '/client-key.pem',
            ]);
        }
        Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 3));
        Assert::same($client->recv(1), $withCert ? 'Y' : 'N');
        $client->close();
    }
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = new Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE, SWOOLE_SOCK_TCP | SWOOLE_SSL);
    $server->set([
        'worker_num' => 1,
        'ssl_cert_file' => SSL_FILE_DIR . '/server-cert.pem',
        'ssl_key_file' => SSL_FILE_DIR . '/server-key.pem',
        'ssl_client_cert_file' => SSL_FILE_DIR . '/ca-cert.pem',
        'ssl_verify_peer' => false,
    ]);
    $server->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $server->on('connect', function (Server $server, int $fd) {
        $info = $server->getClientInfo($fd);
        Assert::isArray($info);
        $server->send($fd, empty($info['ssl_client_cert']) ? 'N' : 'Y');
    });
    $server->on('receive', function () {});
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
