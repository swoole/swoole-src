--TEST--
swoole_server: getClientInfo in a peer-initiated close callback
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Server;
use Swoole\Constant;
use Swoole\Timer;

$pm = new SwooleTest\ProcessManager;

$pm->parentFunc = function ($pid) use ($pm) {
    Co\run(function () use ($pm) {
        $client = new Swoole\Coroutine\Client(SWOOLE_SOCK_TCP );
        if (!$client->connect('127.0.0.1', $pm->getFreePort())) {
            exit("connect failed\n");
        }
        $client->send("close");
        $data = $client->recv();
        Assert::same($data, 'close');
        $client->close();
        echo "DONE\n";
    });
    Assert::true($pm->wait());
    $pm->kill();
};

$pm->childFunc = function () use ($pm) {
    $serv = new Server('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS);
    $serv->set([
        'worker_num' => 1,
        'log_file' => TEST_LOG_FILE,
    ]);
    $serv->on('workerStart', function ($serv) use ($pm) {
        $pm->wakeup();
    });
    $serv->on('receive', function (Server $serv, $fd, $reactor_id, $data) {
        // A server-initiated close may retire the slot before its deferred PHP callback runs.
        // A peer-initiated close keeps the metadata available while the worker handles the notification.
        $serv->send($fd, $data);
    });
    $serv->on('close', function (Server $serv, $fd, $wid) use ($pm) {
        $info = $serv->getClientInfo($fd);
        Assert::isArray($info);
        Assert::eq($info['close_errno'], 0);
        $pm->wakeup();
    });
    $serv->start();
};

$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
