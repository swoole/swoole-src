--TEST--
swoole_server: IPv6 IPMOD keeps TCP and UDP senders on the same worker across source ports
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
use Swoole\Coroutine;
use Swoole\Coroutine\Client;
use Swoole\Server;
use function Swoole\Coroutine\run;

Assert::setThrowException(true);
$closed = new Atomic();
$pm = new ProcessManager();
$pm->initFreePorts(2);
$pm->parentFunc = function () use ($pm, $closed) {
    try {
        run(function () use ($pm, $closed) {
            foreach ([SWOOLE_SOCK_TCP6, SWOOLE_SOCK_UDP6] as $type) {
                $clients = [];
                $ports = [];
                for ($i = 0; $i < 8; $i++) {
                    $client = new Client($type);
                    $client->set(['open_eof_check' => true, 'package_eof' => "\n"]);
                    Assert::true($client->connect('::1', $pm->getFreePort($type === SWOOLE_SOCK_TCP6 ? 0 : 1), 5));
                    $ports[] = $client->getsockname()['port'];
                    // The 16-byte DJB2 hash of ::1 selects worker 2 out of four.
                    Assert::same($client->send('ping'), 4);
                    Assert::same($client->recv(), "2\n");
                    Assert::same($client->send('ping'), 4);
                    Assert::same($client->recv(), "2\n");
                    $clients[] = $client;
                }
                Assert::same(count(array_unique($ports)), 8);
                foreach ($clients as $client) {
                    $client->close();
                }
            }
            $deadline = microtime(true) + 5;
            while ($closed->get() < 8 && microtime(true) < $deadline) {
                Coroutine::sleep(0.001);
            }
            Assert::same($closed->get(), 8);
        });
    } finally {
        $pm->kill();
    }
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm, $closed) {
    $server = new Server('::1', $pm->getFreePort(), SWOOLE_PROCESS, SWOOLE_SOCK_TCP6);
    Assert::notEmpty($server->listen('::1', $pm->getFreePort(1), SWOOLE_SOCK_UDP6));
    $server->set([
        'worker_num' => 4,
        'reactor_num' => 1,
        'dispatch_mode' => 4,
        'log_file' => '/dev/null',
    ]);
    $sessions = [];
    $server->on('workerStart', function (Server $server, int $workerId) use ($pm) {
        if ($workerId === 0) {
            $pm->wakeup();
        }
    });
    $server->on('connect', function (Server $server, int $fd) use (&$sessions) {
        Assert::same($server->worker_id, 2);
        Assert::false(isset($sessions[$fd]));
        $sessions[$fd] = true;
    });
    $server->on('receive', function (Server $server, int $fd, int $reactorId, string $data) use (&$sessions) {
        Assert::true(isset($sessions[$fd]));
        Assert::same($data, 'ping');
        Assert::true($server->send($fd, $server->worker_id . "\n"));
    });
    $server->on('close', function (Server $server, int $fd) use (&$sessions, $closed) {
        Assert::true(isset($sessions[$fd]));
        unset($sessions[$fd]);
        $closed->add();
    });
    $server->on('packet', function (Server $server, string $data, array $client) {
        Assert::same($data, 'ping');
        Assert::true($server->sendto($client['address'], $client['port'], $server->worker_id . "\n"));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
