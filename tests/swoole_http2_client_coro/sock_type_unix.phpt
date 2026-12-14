--TEST--
swoole_http2_client_coro: sock type unix
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Http\Server;
use Swoole\Http2\Request;
use Swoole\Coroutine\Http2\Client;

$pm = new SwooleTest\ProcessManager;
$pm->parentFunc = function () use ($pm) {
    go(function () {
        foreach (['unix:/', 'unix://', 'unix:///'] as $prefix) {
            $client = new Client($prefix . UNIXSOCK_PATH, 0, false);
            Assert::true($client->connect());
            foreach ([null, 'example.test:8080'] as $host) {
                $req = new Request();
                $req->method = 'POST';
                if ($host !== null) {
                    $req->headers = ['Host' => $host];
                }
                Assert::greaterThan($client->send($req), 0);
                $result = $client->recv(2);
                Assert::same($result->statusCode, 200);
                Assert::same($result->data, $host ?? 'localhost');
            }
            $client->close();
        }
    });
    Swoole\Event::wait();
    @unlink(UNIXSOCK_PATH);
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = new Server(UNIXSOCK_PATH, 0, SWOOLE_BASE, SWOOLE_SOCK_UNIX_STREAM);
    $server->set([
        'worker_num' => 1,
        'open_http2_protocol' => true
    ]);
    $server->on("workerStart", function ($server) use ($pm) {
        $pm->wakeup();
    });
    $server->on('request', function (\Swoole\Http\Request $request, Swoole\Http\Response $response) {
        $response->end($request->header['host']);
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
