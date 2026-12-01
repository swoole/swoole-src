--TEST--
swoole_server: dispatch close/discard results preserve lifecycle events and close raw or framed connections
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Atomic;
use Swoole\Coroutine;
use Swoole\Coroutine\Client;
use Swoole\Server;
use function Swoole\Coroutine\run;

foreach (['raw', 'eof', 'length'] as $protocol) {
    $controlMode = new Atomic();
    $connects = new Atomic();
    $closes = new Atomic();
    $receives = new Atomic();
    $pm = new ProcessManager();
    $pm->parentFunc = function () use ($pm, $protocol, $controlMode, $connects, $closes, $receives) {
        run(function () use ($pm, $protocol, $controlMode, $connects, $closes, $receives) {
            $frame = static function (string $body) use ($protocol): string {
                if ($protocol === 'length') {
                    return pack('N', strlen($body)) . $body;
                }
                return $protocol === 'eof' ? $body . "\r\n" : $body;
            };
            $expectedCloses = 0;
            foreach ([0, 1] as $mode) {
                $controlMode->set($mode);
                foreach (['dispatch', 'peer', 'active'] as $closeBy) {
                    $client = new Client(SWOOLE_SOCK_TCP);
                    $client->set(['open_eof_check' => true, 'package_eof' => "\n"]);
                    Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 5));
                    // CONNECT must reach the worker even when the callback returns DISCARD/CLOSE.
                    Assert::same($client->recv(), "ready\n");
                    Assert::same($client->send($frame('keep')), strlen($frame('keep')));
                    Assert::same($client->recv(), "keep\n");
                    if ($closeBy === 'peer') {
                        Assert::true($client->close());
                    } else {
                        $data = $closeBy === 'dispatch' ? $frame('close') . $frame('after') : $frame('active');
                        Assert::same($client->send($data), strlen($data));
                        $reply = $client->recv();
                        Assert::true($reply === '' || ($reply === false && $client->errCode === SOCKET_ECONNRESET));
                        $client->close();
                    }
                    // The callback may run just after the client observes EOF.
                    $expectedCloses++;
                    $deadline = microtime(true) + 5;
                    while ($closes->get() < $expectedCloses && microtime(true) < $deadline) {
                        Coroutine::sleep(0.001);
                    }
                    Assert::same($closes->get(), $expectedCloses);
                }
            }
            Assert::same($connects->get(), 6);
            Assert::same($receives->get(), 8);
        });
        $pm->kill();
    };
    $pm->childFunc = function () use ($pm, $protocol, $controlMode, $connects, $closes, $receives) {
        $server = new Server('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS);
        $body = static function (string $data) use ($protocol): string {
            if ($protocol === 'length') {
                return substr($data, 4);
            }
            return $protocol === 'eof' ? substr($data, 0, -2) : $data;
        };
        $settings = [
            'worker_num' => 2,
            'reactor_num' => 2,
            'dispatch_mode' => 2,
            'log_file' => '/dev/null',
            'dispatch_func' => static function (Server $server, int $fd, int $type, string $data = '') use ($controlMode, $body) {
                if ($data === '') {
                    return $controlMode->get() === 0
                        ? SWOOLE_DISPATCH_RESULT_DISCARD_PACKET : SWOOLE_DISPATCH_RESULT_CLOSE_CONNECTION;
                }
                return str_starts_with($body($data), 'close')
                    ? SWOOLE_DISPATCH_RESULT_CLOSE_CONNECTION : SWOOLE_DISPATCH_RESULT_USERFUNC_FALLBACK;
            },
        ];
        if ($protocol === 'length') {
            $settings += [
                'open_length_check' => true,
                'package_length_type' => 'N',
                'package_length_offset' => 0,
                'package_body_offset' => 4,
            ];
        } elseif ($protocol === 'eof') {
            $settings += ['open_eof_split' => true, 'package_eof' => "\r\n"];
        }
        $server->set($settings);
        $sessions = [];
        $server->on('workerStart', function (Server $server, int $workerId) use ($pm) {
            if ($workerId === 0) {
                $pm->wakeup();
            }
        });
        $server->on('connect', function (Server $server, int $fd) use (&$sessions, $connects) {
            Assert::false(isset($sessions[$fd]));
            $sessions[$fd] = true;
            $connects->add();
            Assert::true($server->send($fd, "ready\n"));
        });
        $server->on('receive', function (Server $server, int $fd, int $reactorId, string $data) use (&$sessions, $body, $receives) {
            Assert::true(isset($sessions[$fd]));
            $data = $body($data);
            Assert::true($data === 'keep' || $data === 'active');
            $receives->add();
            if ($data === 'active') {
                Assert::true($server->close($fd));
            } else {
                Assert::true($server->send($fd, "keep\n"));
            }
        });
        $server->on('close', function (Server $server, int $fd) use (&$sessions, $closes) {
            Assert::true(isset($sessions[$fd]));
            unset($sessions[$fd]);
            $closes->add();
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
