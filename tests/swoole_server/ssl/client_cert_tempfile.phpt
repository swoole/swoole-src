--TEST--
swoole_server/ssl: temporary peer certificates survive worker dispatch and are removed on active/passive close
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_no_ssl();
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../../include/config.php';
require __DIR__ . '/../../include/Assert.php';
require __DIR__ . '/../../include/lib/src/ProcessManager.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Client;
use SwooleTest\Assert;

$directory = sys_get_temp_dir() . '/swoole-peer-cert-' . bin2hex(random_bytes(8));
Assert::true(mkdir($directory, 0700));

foreach ([SWOOLE_DISPATCH_ROUND, SWOOLE_DISPATCH_IDLE_WORKER] as $mode) {
    foreach ([false, true] as $active) {
        $pm = new SwooleTest\ProcessManager;
        $pm->parentFunc = function () use ($pm, $directory, $active, $mode) {
            Coroutine\run(function () use ($pm, $directory, $active, $mode) {
                $workers = [];
                for ($round = 0; $round < 10; $round++) {
                    $client = new Client(SWOOLE_SOCK_TCP | SWOOLE_SSL);
                    $client->set([
                        'ssl_cert_file' => SSL_FILE_DIR . '/client-cert.pem',
                        'ssl_key_file' => SSL_FILE_DIR . '/client-key.pem',
                    ]);
                    Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 2));
                    for ($request = 0; $request < ($active ? 1 : 2); $request++) {
                        Assert::same($client->send('ping'), 4);
                        $reply = json_decode($client->recv(2), true, flags: JSON_THROW_ON_ERROR);
                        Assert::same($reply['organization'], 'swoole');
                        $workers[$reply['worker']] = true;
                    }
                    if ($active) {
                        $closed = $client->recv(2);
                        if ($closed === false) {
                            Assert::oneOf($client->errCode, [SWOOLE_ERROR_SSL_RESET, SOCKET_ECONNRESET]);
                        } else {
                            Assert::same($closed, '');
                        }
                    } else {
                        // A certificate must actually exist before testing its removal.
                        $files = glob($directory . '/*.pem');
                        Assert::count($files, 1);
                        $certificate = openssl_x509_parse(file_get_contents($files[0]));
                        Assert::same($certificate['subject']['O'], 'swoole');
                    }
                    $client->close();
                    for ($attempt = 0; $attempt < 100 && glob($directory . '/*.pem'); $attempt++) {
                        Coroutine::sleep(0.01);
                    }
                    Assert::same(glob($directory . '/*.pem'), []);
                }
                if (!$active && $mode === SWOOLE_DISPATCH_ROUND) {
                    ksort($workers);
                    Assert::same(array_keys($workers), [0, 1]);
                }
            });
            $pm->kill();
        };
        $pm->childFunc = function () use ($pm, $mode, $active, $directory) {
            $server = new Swoole\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS, SWOOLE_SOCK_TCP | SWOOLE_SSL);
            $server->set([
                'worker_num' => 2,
                'reactor_num' => 1,
                'dispatch_mode' => $mode,
                'task_tmpdir' => $directory,
                'log_level' => SWOOLE_LOG_NONE,
                'ssl_cert_file' => SSL_FILE_DIR . '/server-cert.pem',
                'ssl_key_file' => SSL_FILE_DIR . '/server-key.pem',
                'ssl_verify_peer' => true,
                'ssl_allow_self_signed' => true,
                'ssl_client_cert_file' => SSL_FILE_DIR . '/ca-cert.pem',
            ]);
            $server->on('workerStart', function ($server, $id) use ($pm) {
                if ($id === 0) {
                    $pm->wakeup();
                }
            });
            $server->on('receive', function ($server, $fd, $rid, $data) use ($active) {
                $info = $server->getClientInfo($fd);
                $certificate = openssl_x509_parse($info['ssl_client_cert']);
                Assert::true($server->send($fd, json_encode([
                    'organization' => $certificate['subject']['O'],
                    'worker' => $server->worker_id,
                ])));
                if ($active) {
                    Assert::true($server->close($fd));
                }
            });
            $server->start();
        };
        $pm->childFirst();
        $pm->run();
    }
}
Assert::true(rmdir($directory));
echo "DONE\n";
?>
--EXPECT--
DONE
