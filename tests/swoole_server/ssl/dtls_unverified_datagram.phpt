--TEST--
swoole_server/ssl: a datagram that never completes the DTLS cookie exchange holds no connection
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_no_ssl();
skip('DTLS is required', !defined('SWOOLE_SSL_DTLS'));
ob_start();
(new ReflectionExtension('swoole'))->info();
skip('BoringSSL does not provide DTLSv1_listen()', stripos(ob_get_clean(), 'BoringSSL') !== false);
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

const STRAY_DATAGRAMS = 64;

$pm = new SwooleTest\ProcessManager;

$pm->parentFunc = function ($pid) use ($pm) {
    for ($i = 0; $i < STRAY_DATAGRAMS; $i++) {
        $stray = stream_socket_client('udp://127.0.0.1:' . $pm->getFreePort());
        fwrite($stray, 'x');
        fclose($stray);
    }
    usleep(200000);

    $client = new Swoole\Client(SWOOLE_SOCK_UDP | SWOOLE_SSL, SWOOLE_SOCK_SYNC);
    if (!$client->connect('127.0.0.1', $pm->getFreePort())) {
        exit("connect failed\n");
    }
    $client->send('stats');
    $stats = json_decode($client->recv(), true);
    // Only the client that finished the handshake owns a connection.
    Assert::same($stats['connection_num'], 1);
    Assert::same($stats['accept_count'], 1);
    $pm->kill();
    echo "DONE\n";
};

$pm->childFunc = function () use ($pm) {
    $serv = new Swoole\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE, SWOOLE_SOCK_UDP | SWOOLE_SSL);
    $serv->set([
        'worker_num' => 1,
        'log_file' => '/dev/null',
        'ssl_cert_file' => SSL_FILE_DIR . '/server.crt',
        'ssl_key_file' => SSL_FILE_DIR . '/server.key',
    ]);
    $serv->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $serv->on('receive', function ($serv, $fd, $tid, $data) {
        $serv->send($fd, json_encode($serv->stats()));
    });
    $serv->start();
};

$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
