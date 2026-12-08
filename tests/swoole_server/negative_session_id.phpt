--TEST--
swoole_server: non-positive session ids are rejected by every lookup without touching session_list
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

// Session ids start at 1. Negative ids reached session_list[id % size] with a negative index before
// the lookups rejected them; every public entry point must now fail cleanly in BASE and PROCESS mode.
foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    $pm = new SwooleTest\ProcessManager;
    $pm->parentFunc = function () use ($pm) {
        Swoole\Coroutine\run(function () use ($pm) {
            $client = new Swoole\Coroutine\Client(SWOOLE_SOCK_TCP);
            Assert::true($client->connect('127.0.0.1', $pm->getFreePort()));
            Assert::notEmpty($client->send("probe\r\n\r\n"));
            Assert::same($client->recv(), "DONE\n");
        });
        $pm->kill();
    };
    $pm->childFunc = function () use ($pm, $mode) {
        $server = new Swoole\Server('127.0.0.1', $pm->getFreePort(), $mode);
        $server->set(['worker_num' => 1, 'log_file' => '/dev/null', 'open_eof_check' => true, 'package_eof' => "\r\n\r\n"]);
        $server->on('workerStart', function () use ($pm) {
            $pm->wakeup();
        });
        $server->on('receive', function (Swoole\Server $serv, int $fd, int $rid, string $data) {
            foreach ([-1, -5, -1048575, PHP_INT_MIN + 1, 0] as $bad) {
                Assert::false($serv->exists($bad));
                Assert::false($serv->getClientInfo($bad));
                Assert::false($serv->pause($bad));
                Assert::false($serv->resume($bad));
                Assert::false($serv->protect($bad));
                Assert::false($serv->close($bad));
                Assert::false(@$serv->send($bad, 'x'));
                Assert::false(@$serv->sendwait($bad, 'x'));
                if ($bad !== 0) { // 0 means "from the first connection"
                    Assert::false($serv->getClientList($bad));
                }
            }
            Assert::true($serv->exists($fd));
            Assert::true($serv->send($fd, "DONE\n"));
        });
        $server->start();
    };
    $pm->childFirst();
    $pm->run();
}
echo "OK\n";
?>
--EXPECT--
OK
