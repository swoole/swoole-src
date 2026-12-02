--TEST--
swoole_server: datagrams preserve custom dispatch and fall back to FDMOD for unsupported modes
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Atomic;
use Swoole\Coroutine\Client;
use Swoole\Server;
use function Swoole\Coroutine\run;

Assert::same(SWOOLE_DISPATCH_USERFUNC, 6);

// The routing key uses the IPv4 address in native byte order; IPMOD uses host order.
$routeKey = unpack('L', pack('N', ip2long('127.0.0.1')))[1];
foreach ([2, 4, 5, SWOOLE_DISPATCH_USERFUNC, 8, 9, 10] as $mode) {
    $fallback = new Atomic();
    $calls = new Atomic();
    $pm = new ProcessManager();
    $pm->parentFunc = function () use ($pm, $mode, $routeKey, $fallback, $calls) {
        run(function () use ($pm, $mode, $routeKey, $fallback, $calls) {
            $client = new Client(SWOOLE_SOCK_UDP);
            Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 5));
            foreach ([false, true, false] as $useFallback) {
                $fallback->set((int) $useFallback);
                Assert::same($client->send('ping'), 4);
                $expected = $useFallback ? ($mode === 4 ? ip2long('127.0.0.1') % 4 : $routeKey % 4) : 2;
                Assert::same($client->recv(), (string) $expected);
            }
            Assert::same($calls->get(), 3);
            $client->close();
        });
        $pm->kill();
    };
    $pm->childFunc = function () use ($pm, $mode, $routeKey, $fallback, $calls) {
        $server = new Server('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS, SWOOLE_SOCK_UDP);
        $server->set([
            'worker_num' => 4,
            'reactor_num' => 1,
            'dispatch_mode' => $mode,
            'log_file' => '/dev/null',
            'dispatch_func' => static function (Server $server, int $fd, int $type) use ($routeKey, $fallback, $calls) {
                Assert::same($fd, $routeKey);
                $calls->add();
                return $fallback->get() ? SWOOLE_DISPATCH_RESULT_USERFUNC_FALLBACK : 2;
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
}
echo "DONE\n";
?>
--EXPECT--
DONE
