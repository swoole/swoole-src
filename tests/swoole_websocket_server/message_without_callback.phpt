--TEST--
swoole_websocket_server: a frame on a port without an onMessage callback closes the connection
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Http\Client;
use Swoole\Http\Server;
use SwooleTest\ProcessManager;

foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    $pm = new ProcessManager();
    $pm->parentFunc = function () use ($pm) {
        Co\run(function () use ($pm) {
            $workerPid = httpGetBody("http://127.0.0.1:{$pm->getFreePort()}/");
            Assert::greaterThan((int) $workerPid, 0);

            $client = new Client('127.0.0.1', $pm->getFreePort());
            $client->set(['timeout' => 3]);
            Assert::true($client->upgrade('/'));
            Assert::true($client->push('hello'));
            // No callback can take the message, so the server closes the connection.
            Assert::isEmpty($client->recv());
            Assert::false($client->connected);
            $client->close();

            // The same worker keeps serving.
            Assert::same(httpGetBody("http://127.0.0.1:{$pm->getFreePort()}/"), $workerPid);
        });
        $pm->kill();
        echo "DONE\n";
    };
    $pm->childFunc = function () use ($pm, $mode) {
        $server = new Server('127.0.0.1', $pm->getFreePort(), $mode);
        $server->set(['worker_num' => 1, 'open_websocket_protocol' => true, 'log_file' => '/dev/null']);
        $server->on('workerStart', function () use ($pm) {
            $pm->wakeup();
        });
        $server->on('request', function ($request, $response) {
            $response->end((string) getmypid());
        });
        $server->on('receive', function () {});
        $server->start();
    };
    $pm->childFirst();
    $pm->run();
}
?>
--EXPECT--
DONE
DONE
