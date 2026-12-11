--TEST--
swoole_server: Unix datagram FDMOD uses CRC32C of the peer path without sockaddr metadata
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Atomic;
use Swoole\Coroutine\Socket;
use Swoole\Server;
use function Swoole\Coroutine\run;

Assert::setThrowException(true);
$prefix = '/tmp/sw-dgram-crc-' . getmypid();
$serverPath = $prefix . '.server';
$peerPaths = [$prefix . str_repeat('a', 32) . '.peer', $prefix . '.short', $prefix . str_repeat('b', 32) . '.peer'];
$keys = array_map(static fn ($path) => (int) hexdec(hash('crc32c', $path)), $peerPaths);
$calls = new Atomic();
$pm = new ProcessManager();
$pm->parentFunc = function () use ($pm, $serverPath, $peerPaths, $keys, $calls) {
    try {
        run(function () use ($serverPath, $peerPaths, $keys, $calls) {
            $clients = [];
            foreach ($peerPaths as $peerPath) {
                $client = new Socket(AF_UNIX, SOCK_DGRAM, 0);
                Assert::true($client->bind($peerPath));
                Assert::true($client->connect($serverPath, 0, 5));
                $clients[] = $client;
            }
            // Revisit a short path after long peers have used the shared receive buffer.
            foreach ([0, 1, 2, 1, 0, 1] as $index) {
                Assert::same($clients[$index]->send('ping'), 4);
                Assert::same($clients[$index]->recv(2, 5), ($keys[$index] % 4) . "\n");
            }
            Assert::same($calls->get(), 6);
            foreach ($clients as $client) {
                Assert::true($client->close());
            }
        });
    } finally {
        $pm->kill();
        foreach (array_merge([$serverPath], $peerPaths) as $path) {
            @unlink($path);
        }
    }
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm, $serverPath, $keys, $calls) {
    $server = new Server($serverPath, 0, SWOOLE_PROCESS, SWOOLE_SOCK_UNIX_DGRAM);
    $server->set([
        'worker_num' => 4,
        'reactor_num' => 1,
        'dispatch_mode' => 2,
        'log_file' => '/dev/null',
        'dispatch_func' => static function (Server $server, int $fd, int $type) use ($keys, $calls) {
            Assert::true(in_array($fd, $keys, true));
            $calls->add();
            return SWOOLE_DISPATCH_RESULT_USERFUNC_FALLBACK;
        },
    ]);
    $server->on('workerStart', function (Server $server, int $workerId) use ($pm) {
        if ($workerId === 0) {
            $pm->wakeup();
        }
    });
    $server->on('packet', function (Server $server, string $data, array $client) {
        Assert::same($data, 'ping');
        Assert::same($server->worker_id, (int) hexdec(hash('crc32c', $client['address'])) % 4);
        Assert::true($server->send($client['address'], $server->worker_id . "\n"));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
