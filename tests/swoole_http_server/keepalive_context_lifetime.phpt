--TEST--
swoole_http_server: keepalive requests isolate retained Request and Response objects
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    try {
        Co\run(function () use ($pm) {
            $client = new Swoole\Coroutine\Http\Client('127.0.0.1', $pm->getFreePort());
            $client->set(['keep_alive' => true, 'timeout' => 5]);
            foreach (['warm' => 201, 'hold' => 200, 'release' => 200, 'again' => 200] as $body => $status) {
                Assert::true($client->post('/', $body));
                Assert::same($client->statusCode, $status);
                Assert::same($client->body, $body);
            }
            $client->close();
        });
    } finally {
        $pm->kill();
    }
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set(['worker_num' => 1, 'log_file' => '/dev/null']);
    $server->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $server->on('request', function ($request, $response) {
        static $fd, $oldRequest, $oldResponse;
        $body = $request->rawContent();
        if ($body === 'warm') {
            $fd = $request->fd;
            $response->status(201);
        } else {            Assert::same($request->fd, $fd);

        }
        if ($body === 'hold') {
            $oldRequest = $request;
            $oldResponse = $response;
        } elseif ($body === 'release') {
            Assert::same($oldRequest->rawContent(), 'hold');
            $oldRequest = null;
            Assert::false($oldResponse->end('stale'));
            $oldResponse = null;
        }
        $response->end($body);
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
