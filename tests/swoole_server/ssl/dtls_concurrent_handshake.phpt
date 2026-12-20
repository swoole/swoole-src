--TEST--
swoole_server/ssl: concurrent DTLS handshakes preserve each peer's queued datagrams
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_no_ssl();
skip('DTLS is required', !defined('SWOOLE_SSL_DTLS'));
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Client;
use Swoole\Server;

const CLIENTS = 24;

$pm = new SwooleTest\ProcessManager;
$pm->parentFunc = function () use ($pm) {
    try {
        Coroutine\run(function () use ($pm) {
            $connected = new Coroutine\Channel(CLIENTS);
            $release = new Coroutine\Channel(CLIENTS);
            for ($i = 0; $i < CLIENTS; $i++) {
                go(function () use ($pm, $connected, $release, $i) {
                    $client = new Client(SWOOLE_SOCK_UDP | SWOOLE_SSL);
                    Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 5));
                    $connected->push(true);
                    Assert::true($release->pop(10));
                    foreach (["first:$i", "next:$i"] as $message) {
                        Assert::same($client->send($message), strlen($message));
                        Assert::same($client->recv(5), $message);
                    }
                    $client->close();
                });
            }
            for ($i = 0; $i < CLIENTS; $i++) {
                Assert::true($connected->pop(10));
            }
            for ($i = 0; $i < CLIENTS; $i++) {
                $release->push(true);
            }
        });
    } finally {
        $pm->kill();
    }
};
$pm->childFunc = function () use ($pm) {
    $server = new Server('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS, SWOOLE_SOCK_UDP | SWOOLE_SSL);
    $server->set([
        'worker_num' => 2,
        'reactor_num' => 2,
        'log_file' => '/dev/null',
        'ssl_cert_file' => SSL_FILE_DIR . '/server.crt',
        'ssl_key_file' => SSL_FILE_DIR . '/server.key',
    ]);
    $server->on('workerStart', function (Server $server, int $worker) use ($pm) {
        if ($worker === 0) {
            $pm->wakeup();
        }
    });
    $server->on('receive', function (Server $server, int $fd, int $reactor, string $data) {
        Assert::true($server->send($fd, $data));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
