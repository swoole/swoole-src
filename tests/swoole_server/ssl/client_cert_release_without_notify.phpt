--TEST--
swoole_server/ssl: client-certificate connections close completely under dispatch_mode without onClose
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_no_ssl();
skip_if_in_valgrind();
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Client;

const ROUNDS = 100;

$pm = new SwooleTest\ProcessManager;

$pm->parentFunc = function ($pid) use ($pm) {
    Coroutine\run(function () use ($pm) {
        $probe = function (string $command) use ($pm): string {
            $client = new Client(SWOOLE_SOCK_TCP | SWOOLE_SSL);
            $client->set([
                'ssl_cert_file' => SSL_FILE_DIR . '/client-cert.pem',
                'ssl_key_file' => SSL_FILE_DIR . '/client-key.pem',
            ]);
            Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 2));
            Assert::notSame($client->send($command), false);
            $reply = $client->recv(2);
            Assert::assert(is_string($reply));
            $client->close();
            return $reply;
        };
        // Round-robin dispatch runs without onConnect/onClose, yet the worker that receives the
        // CONNECT event still stores the peer certificate and must release it on close.
        for ($i = 0; $i < ROUNDS; $i++) {
            Assert::same($probe('ping'), 'pong');
        }
        // Every closed connection must be fully retired by the reactor after the worker released
        // the certificate; only the probe connection itself may remain.
        $remaining = 0;
        for ($attempt = 0; $attempt < 50; $attempt++) {
            $remaining = (int) $probe('connections');
            if ($remaining <= 1) {
                break;
            }
            Coroutine::sleep(0.02);
        }
        Assert::same($remaining, 1, "{$remaining} connections still open after " . ROUNDS . " closes");
    });
    $pm->kill();
    echo "DONE\n";
};

$pm->childFunc = function () use ($pm) {
    $serv = new Swoole\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS, SWOOLE_SOCK_TCP | SWOOLE_SSL);
    $serv->set([
        'worker_num' => 2,
        'dispatch_mode' => SWOOLE_DISPATCH_ROUND,
        'log_level' => SWOOLE_LOG_NONE,
        'ssl_cert_file' => SSL_FILE_DIR . '/server-cert.pem',
        'ssl_key_file' => SSL_FILE_DIR . '/server-key.pem',
        'ssl_verify_peer' => true,
        'ssl_allow_self_signed' => true,
        'ssl_client_cert_file' => SSL_FILE_DIR . '/ca-cert.pem',
    ]);
    $serv->on('workerStart', function ($serv, $worker_id) use ($pm) {
        if ($worker_id === 0) {
            $pm->wakeup();
        }
    });
    $serv->on('receive', function ($serv, $fd, $tid, $data) {
        $serv->send($fd, $data === 'connections' ? (string) $serv->stats()['connection_num'] : 'pong');
    });
    $serv->start();
};

$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
