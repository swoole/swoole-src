--TEST--
swoole_server: empty UDP, UDP6 and Unix datagrams reach onPacket in BASE and PROCESS modes
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip('Empty datagram delivery is a native-only option; no PHP setting is exposed yet');
skip_if_win();
skip_if_no_ipv6();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;
use Swoole\Server;
use function Swoole\Coroutine\run;

Assert::setThrowException(true);
$packets = ['', 'after', '', 'last'];
foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    foreach ([SWOOLE_SOCK_UDP, SWOOLE_SOCK_UDP6, SWOOLE_SOCK_UNIX_DGRAM] as $type) {
        $prefix = '/tmp/sw-empty-dgram-' . getmypid() . '-' . $mode . '-' . $type;
        $host = $type === SWOOLE_SOCK_UNIX_DGRAM ? $prefix . '.server'
            : ($type === SWOOLE_SOCK_UDP6 ? '::1' : '127.0.0.1');
        $domain = $type === SWOOLE_SOCK_UNIX_DGRAM ? AF_UNIX
            : ($type === SWOOLE_SOCK_UDP6 ? AF_INET6 : AF_INET);
        $pm = new ProcessManager();
        $port = $type === SWOOLE_SOCK_UNIX_DGRAM ? 0
            : ($type === SWOOLE_SOCK_UDP6 ? get_one_free_port_ipv6() : get_one_free_port());
        $pm->parentFunc = function () use ($pm, $host, $port, $domain, $prefix, $packets) {
            try {
                run(function () use ($host, $port, $domain, $prefix, $packets) {
                    $client = new Socket($domain, SOCK_DGRAM, 0);
                    if ($domain === AF_UNIX) {
                        Assert::true($client->bind($prefix . '.peer'));
                    }
                    Assert::true($client->connect($host, $port, 5));
                    // Queue empty packets between normal ones before reading any replies.
                    foreach ($packets as $packet) {
                        Assert::same($client->send($packet), strlen($packet));
                    }
                    foreach ($packets as $index => $packet) {
                        Assert::same($client->recv(256, 5), json_encode([$index, $packet]));
                    }
                    Assert::true($client->close());
                });
            } finally {
                $pm->kill();
                if ($domain === AF_UNIX) {
                    @unlink($host);
                    @unlink($prefix . '.peer');
                }
            }
        };
        $pm->childFunc = function () use ($pm, $host, $port, $type, $mode, $packets) {
            $server = new Server($host, $port, $mode, $type);
            $server->set(['worker_num' => 1, 'reactor_num' => 1, 'log_file' => '/dev/null']);
            $server->on('WorkerStart', static function () use ($pm) {
                $pm->wakeup();
            });
            $received = 0;
            $server->on('Packet', static function (Server $server, string $data, array $peer)
                use ($packets, $type, &$received) {
                Assert::lessThan($received, count($packets));
                Assert::same($data, $packets[$received]);
                $reply = json_encode([$received++, $data]);
                if ($type === SWOOLE_SOCK_UNIX_DGRAM) {
                    Assert::true($server->send($peer['address'], $reply));
                } else {
                    Assert::true($server->sendto($peer['address'], $peer['port'], $reply));
                }
            });
            $server->start();
        };
        $pm->childFirst();
        $pm->run();
    }
}
echo "DONE\n";
?>
--EXPECT--
DONE
