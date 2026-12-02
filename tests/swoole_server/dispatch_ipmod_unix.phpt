--TEST--
swoole_server: Unix IPMOD hashes the complete peer path for stream and datagram sockets
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;
use Swoole\Server;
use function Swoole\Coroutine\run;

Assert::setThrowException(true);
$prefix = '/tmp/sw-ipmod-' . getmypid();
$streamPath = $prefix . '.stream';
$dgramPath = $prefix . '.dgram';
$pm = new ProcessManager();
$pm->parentFunc = function () use ($pm, $prefix, $streamPath, $dgramPath) {
    $paths = [$streamPath, $dgramPath];
    try {
        run(function () use ($prefix, $streamPath, $dgramPath, &$paths) {
            foreach ([SOCK_STREAM => $streamPath, SOCK_DGRAM => $dgramPath] as $type => $serverPath) {
                $clients = [];
                for ($i = 0; $i < 4; $i++) {
                    $peerPath = $prefix . str_repeat('a', 32) . ".$type.$i";
                    $paths[] = $peerPath;
                    $client = new Socket(AF_UNIX, $type, 0);
                    Assert::true($client->bind($peerPath));
                    Assert::true($client->connect($serverPath, 0, 5));
                    // For four workers DJB2 reduces to the seed plus the sum of bytes.
                    $expected = (5381 + array_sum(unpack('C*', $peerPath))) % 4;
                    for ($request = 0; $request < 2; $request++) {
                        Assert::same($client->send('ping'), 4);
                        Assert::same($type === SOCK_STREAM ? $client->recvAll(2, 5) : $client->recv(2, 5), $expected . "\n");
                    }
                    $clients[] = $client;
                }
                foreach ($clients as $client) {
                    Assert::true($client->close());
                }
            }
            // Ordinary Unix stream clients need not bind a peer path.
            $client = new Socket(AF_UNIX, SOCK_STREAM, 0);
            Assert::true($client->connect($streamPath, 0, 5));
            Assert::same($client->send('ping'), 4);
            Assert::same(preg_match('/^[0-3]\n$/', $client->recvAll(2, 5)), 1);
            $client->close();
        });
    } finally {
        $pm->kill();
        foreach ($paths as $path) {
            @unlink($path);
        }
    }
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm, $streamPath, $dgramPath) {
    $server = new Server($streamPath, 0, SWOOLE_PROCESS, SWOOLE_SOCK_UNIX_STREAM);
    Assert::notEmpty($server->listen($dgramPath, 0, SWOOLE_SOCK_UNIX_DGRAM));
    $server->set(['worker_num' => 4, 'reactor_num' => 1, 'dispatch_mode' => 4, 'log_file' => '/dev/null']);
    $sessions = [];
    $server->on('workerStart', function (Server $server, int $workerId) use ($pm) {
        if ($workerId === 0) {
            $pm->wakeup();
        }
    });
    $server->on('connect', function (Server $server, int $fd) use (&$sessions) {
        $sessions[$fd] = true;
    });
    $server->on('receive', function (Server $server, int $fd, int $reactorId, string $data) use (&$sessions) {
        Assert::true(isset($sessions[$fd]));
        Assert::same($data, 'ping');
        Assert::true($server->send($fd, $server->worker_id . "\n"));
    });
    $server->on('close', function (Server $server, int $fd) use (&$sessions) {
        Assert::true(isset($sessions[$fd]));
        unset($sessions[$fd]);
    });
    $server->on('packet', function (Server $server, string $data, array $client) {
        Assert::same($data, 'ping');
        Assert::true($server->send($client['address'], $server->worker_id . "\n"));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
