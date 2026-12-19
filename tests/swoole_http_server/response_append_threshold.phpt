--TEST--
swoole_http_server: end sends headers and bodies up to 32 KiB together
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    try {
        Swoole\Coroutine\run(function () use ($pm) {
            $client = new Swoole\Coroutine\Http\Client('127.0.0.1', $pm->getFreePort());
            foreach ([16385, 32767, 32768, 32769] as $length) {
                Assert::true($client->get("/$length"));
                Assert::same($client->headers['content-length'], (string) $length);
                Assert::same($client->body, str_repeat('x', $length));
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
    $server->set(['worker_num' => 1, 'http_compression' => false, 'log_file' => '/dev/null']);
    $server->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $server->on('Request', function ($request, $response) use ($server) {
        $length = (int) substr($request->server['request_uri'], 1);
        $before = $server->stats()['response_count'];
        Assert::true($response->end(str_repeat('x', $length)));
        Assert::same($server->stats()['response_count'] - $before, $length <= 32768 ? 1 : 2);
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
