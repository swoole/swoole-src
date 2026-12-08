--TEST--
swoole_client_sync: long connection[6]
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$pm = new ProcessManager;
$returned = new Swoole\Atomic;
$closed = new Swoole\Atomic;

$pm->parentFunc = function () use ($pm, $returned, $closed) {

    $client1 = new Swoole\Client(SWOOLE_SOCK_TCP | SWOOLE_KEEP | SWOOLE_SYNC);
    $r = @$client1->connect(TCP_SERVER_HOST, $pm->getFreePort(), 0.5);
    Assert::true($r);
    $client1->send("hello");
    echo $client1->recv();
    $client1->close();

    // Close the peer only after the first client has returned its connection to the pool.
    $returned->wakeup();
    Assert::true($closed->wait(5));

    $client2 = new Swoole\Client(SWOOLE_SOCK_TCP | SWOOLE_KEEP | SWOOLE_SYNC);
    /**
     * recreate socket
     */
    $r = $client2->connect(TCP_SERVER_HOST, $pm->getFreePort(), 0.5);
    Assert::true($r);
    $client2->send("hello");
    echo $client2->recv();
    $client2->close();

    $pm->kill();
};

$pm->childFunc = function () use ($pm, $returned, $closed) {
    $first = true;
    $server = new Swoole\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set(['worker_num' => 1, 'log_file' => '/dev/null']);
    $server->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $server->on('receive', function (Swoole\Server $serv, $fd, $tid, $data) use ($returned, $closed, &$first) {
        $serv->send($fd, "Swoole $data\n");
        if ($first) {
            $first = false;
            Assert::true($returned->wait(5));
            $serv->close($fd);
            Swoole\Event::defer(fn () => $closed->wakeup());
            return;
        }
        $serv->close($fd);
    });
    $server->start();
};

$pm->childFirst();
$pm->run();

?>
--EXPECT--
Swoole hello
Swoole hello
