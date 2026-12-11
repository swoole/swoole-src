--TEST--
swoole_server: IPv6 datagram routing hashes the complete binary address without the source port
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
skip_if_no_ipv6();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Atomic;
use Swoole\Coroutine\Client;
use Swoole\Server;
use function Swoole\Coroutine\run;

Assert::setThrowException(true);
$expectedKey = (int) hexdec(hash('crc32c', inet_pton('::1')));
$calls = new Atomic();
$pm = new ProcessManager();
$pm->parentFunc = function () use ($pm, $expectedKey, $calls) {
    try {
        run(function () use ($pm, $expectedKey, $calls) {
            $clients = [];
            $ports = [];
            for ($i = 0; $i < 4; $i++) {
                $client = new Client(SWOOLE_SOCK_UDP6);
                Assert::true($client->connect('::1', $pm->getFreePort(), 5));
                $ports[] = $client->getsockname()['port'];
                Assert::same($client->send('ping'), 4);
                Assert::same($client->recv(), (string) ($expectedKey % 4));
                $clients[] = $client;
            }
            Assert::same(count(array_unique($ports)), 4);
            Assert::same($calls->get(), 4);
            foreach ($clients as $client) {
                $client->close();
            }
        });
    } finally {
        $pm->kill();
    }
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm, $expectedKey, $calls) {
    $server = new Server('::1', $pm->getFreePort(), SWOOLE_PROCESS, SWOOLE_SOCK_UDP6);
    $server->set([
        'worker_num' => 4,
        'reactor_num' => 1,
        'dispatch_mode' => 2,
        'log_file' => '/dev/null',
        'dispatch_func' => static function (Server $server, int $fd, int $type) use ($expectedKey, $calls) {
            Assert::same($fd, $expectedKey);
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
        Assert::true($server->sendto($client['address'], $client['port'], (string) $server->worker_id));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
