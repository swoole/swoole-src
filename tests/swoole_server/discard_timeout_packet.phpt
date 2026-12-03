--TEST--
swoole_server: discard timeout packet
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Client;
use Swoole\Timer;
use Swoole\Event;
use Swoole\Server;

const TMP_LOG_FILE = '/tmp/swoole.server.log';

$pm = new SwooleTest\ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Co\run(function () use ($pm) {
        $n = 2;
        while($n--) {
            $client = new Client(SWOOLE_SOCK_TCP);
            $client->set([
                'open_eof_check' => true,
                'open_eof_split' => true,
                "package_eof" => "\r\n",
            ]);
            $client->connect('127.0.0.1', $pm->getFreePort());
            $client->send("Swoole\r\nhello world\r\nphp\r\njava\r\n");
            $client->close();
        }
        // Wait for the discarded packets, rather than assuming the worker ran within 800ms.
        $deadline = microtime(true) + 5;
        while (substr_count(file_get_contents(TMP_LOG_FILE),
            'Worker_discard_data() (ERRNO 1007): [2] ignore data') < 8 && microtime(true) < $deadline) {
            Co::sleep(0.001);
        }
    });
    $pm->kill();
    Assert::eq(substr_count(file_get_contents(TMP_LOG_FILE),
        'Worker_discard_data() (ERRNO 1007): [2] ignore data'), 8);
    unlink(TMP_LOG_FILE);
};

$pm->childFunc = function () use ($pm) {
    $serv = new Server('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS);
    $serv->set([
        "package_eof" => "\r\n",
        'open_eof_check' => true,
        'open_eof_split' => true,
        'dispatch_mode' => 3,
        'discard_timeout_request' => true,
        'enable_coroutine' => false,
        "worker_num" => 1,
        'log_file' => TMP_LOG_FILE,
    ]);
    $serv->on('workerStart', function (Server $serv) use ($pm) {
        $pm->wakeup();
        // Block this worker until the reactor has closed both sessions. A coroutine sleep
        // would let it consume requests before the clients' FIN events were processed.
        $deadline = microtime(true) + 5;
        while ($serv->stats()['close_count'] < 2 && microtime(true) < $deadline) {
            usleep(1000);
        }
        Assert::same($serv->stats()['close_count'], 2);
    });
    $serv->on('receive', function (Server $serv, $fd, $rid, $data) {
        $serv->send($fd, "hello {$data}\r\n\r\n");
    });
    $serv->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
