--TEST--
swoole_http_server: a long request target does not reach the regex rewrite rules
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Http\Server;
use SwooleTest\ProcessManager;

foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    $pm = new ProcessManager();
    $pm->parentFunc = function () use ($pm) {
        Co\run(function () use ($pm) {
            $base = "http://127.0.0.1:{$pm->getFreePort()}";
            // Short targets are still rewritten: the handler sees no such request.
            Assert::same(httpGetBody("{$base}/old/hello.txt"), 'rewritten');
            // The long one is left to the request callback instead of being matched.
            Assert::same(httpGetBody("{$base}/old/" . str_repeat('a', 60000)), 'callback');
            Assert::same(httpGetBody("{$base}/old/hello.txt"), 'rewritten');
        });
        $pm->kill();
        echo "DONE\n";
    };
    $pm->childFunc = function () use ($pm, $mode) {
        $root = __DIR__ . '/rewrite_long_url';
        @mkdir("{$root}/new", 0777, true);
        file_put_contents("{$root}/new/hello.txt", 'rewritten');
        $server = new Server('127.0.0.1', $pm->getFreePort(), $mode);
        $server->set([
            'worker_num' => 1,
            'log_file' => '/dev/null',
            'enable_static_handler' => true,
            'document_root' => $root,
            'url_rewrite_rules' => ['~^/old/(.*)$~' => '/new/$1'],
        ]);
        $server->on('workerStart', function () use ($pm) {
            $pm->wakeup();
        });
        $server->on('request', function ($request, $response) {
            $response->end('callback');
        });
        $server->start();
    };
    $pm->childFirst();
    $pm->run();
}
?>
--CLEAN--
<?php
@unlink(__DIR__ . '/rewrite_long_url/new/hello.txt');
@rmdir(__DIR__ . '/rewrite_long_url/new');
@rmdir(__DIR__ . '/rewrite_long_url');
?>
--EXPECT--
DONE
DONE
