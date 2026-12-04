--TEST--
swoole_http_client_coro: NUL bytes in addFile() paths and download() file names are rejected
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Client;
use Swoole\Coroutine\Http\Server;

Coroutine\run(function () {
    $server = new Server('127.0.0.1', 0);
    $hits = 0;
    $server->handle('/', function ($request, $response) use (&$hits) {
        $hits++;
        $response->end('body');
    });
    Coroutine::create(fn () => $server->start());
    $dir = sys_get_temp_dir() . '/swoole-nul-' . getmypid();
    mkdir($dir);
    try {
        $client = new Client('127.0.0.1', $server->port);
        $client->set(['timeout' => 2]);

        // PHP path APIs reject embedded NUL; the C string would otherwise stop at the NUL.
        try {
            $client->addFile(TEST_IMAGE . "\0.txt", 'file');
            echo "addFile: NOT THROWN\n";
        } catch (ValueError $e) {
        }
        Assert::isEmpty($client->uploadFiles ?? []);

        try {
            $client->download('/', "$dir/safe.txt\0/../../etc/passwd");
            echo "download: NOT THROWN\n";
        } catch (Swoole\Coroutine\Http\Client\Exception $e) {
            Assert::same($e->getCode(), SWOOLE_ERROR_INVALID_PARAMS);
        }
        Assert::false(file_exists("$dir/safe.txt"));
        Assert::same($hits, 0);

        Assert::true($client->download('/', "$dir/ok.txt"));
        Assert::same(file_get_contents("$dir/ok.txt"), 'body');
        echo "DONE\n";
    } finally {
        @unlink("$dir/ok.txt");
        @rmdir($dir);
        $server->shutdown();
    }
});
?>
--EXPECT--
DONE
