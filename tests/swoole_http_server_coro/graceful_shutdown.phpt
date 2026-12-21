--TEST--
swoole_http_server_coro: graceful shutdown
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Event;
use Swoole\Runtime;

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    $errors = '';
    $bodies = [];
    Runtime::setHookFlags(SWOOLE_HOOK_ALL);
    Co\run(function () use ($pm, &$errors, &$bodies) {
        $bodies['index'] = httpGetBody("http://127.0.0.1:{$pm->getFreePort()}/");

        go(function () use ($pm, &$errors, &$bodies) {
            try {
                $bodies['sleep'] = httpGetBody("http://127.0.0.1:{$pm->getFreePort()}/sleep");
            } catch (Throwable $e) {
                $errors .= $e->getMessage() . PHP_EOL;
            }
        });

        go(function () use ($pm, &$errors, &$bodies) {
            $bodies['shutdown'] = httpGetBody("http://127.0.0.1:{$pm->getFreePort()}/shutdown");
            try {
                echo httpGetBody("http://127.0.0.1:{$pm->getFreePort()}/") . PHP_EOL;
            } catch (Throwable $e) {
                $errors .= $e->getMessage() . PHP_EOL;
            }
        });
    });

    Assert::contains($errors, 'Connection reset by peer');
    Assert::same($bodies['index'], 'index');
    Assert::same($bodies['shutdown'], 'shutdown');
    Assert::same($bodies['sleep'], 'sleep');
    echo "index\nshutdown\nsleep\ndone\n";
};
$pm->childFunc = function () use ($pm) {
    Co\run(function () use ($pm) {
        $active = new Co\Channel(1);
        $server = new Co\Http\Server("127.0.0.1", $pm->getFreePort(), false);
        $server->handle('/', function ($request, $response) {
            $response->end("index");
        });
        $server->handle('/sleep', function ($request, $response) use ($active) {
            $active->push(true);
            Co::sleep(0.2);
            $response->end("sleep");
        });
        $server->handle('/shutdown', function ($request, $response) use ($server, $active) {
            Assert::true($active->pop(5));
            $response->end("shutdown");
            $server->shutdown();
        });
        $pm->wakeup();
        $server->start();
    });
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
index
shutdown
sleep
done
