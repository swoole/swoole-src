--TEST--
swoole_http_server: Response::create() refuses a request that already has a response
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Http\Request;
use Swoole\Http\Response;

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Swoole\Coroutine\run(function () use ($pm) {
        Assert::same(httpGetBody("http://127.0.0.1:{$pm->getFreePort()}/"), 'OK');
        Assert::same(httpGetBody("http://127.0.0.1:{$pm->getFreePort()}/"), 'OK');
    });
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set(['log_file' => '/dev/null', 'http_compression' => false]);
    $server->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $server->on('Request', function (Request $request, Response $response) use ($server) {
        // The request handed to onRequest is already bound to $response.
        try {
            $GLOBALS['keep'] = Response::create([$server, $request], $request->fd);
            Assert::true(false, 'expected an exception');
        } catch (Swoole\Exception $e) {
            Assert::same($e->getCode(), SWOOLE_ERROR_INVALID_PARAMS);
        }

        // A standalone request accepts exactly one response.
        $raw = Request::create();
        $data = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        Assert::same($raw->parse($data), strlen($data));
        $first = Response::create([$server, $raw], $request->fd);
        Assert::isInstanceOf($first, Response::class);
        try {
            Response::create([$server, $raw], $request->fd);
            Assert::true(false, 'expected an exception');
        } catch (Swoole\Exception $e) {
            Assert::same($e->getCode(), SWOOLE_ERROR_INVALID_PARAMS);
        }
        $first->detach();
        unset($first, $raw);

        $response->end('OK');
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
