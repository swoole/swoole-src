--TEST--
swoole_http_server/static_handler: a location does not cover files reached through ".." outside it
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Http\Request;
use Swoole\Http\Response;
use Swoole\Http\Server;

$root = sys_get_temp_dir() . '/swoole_static_location_' . getmypid();
mkdir($root . '/static', 0755, true);
file_put_contents($root . '/static/a.txt', 'public asset');
file_put_contents($root . '/app.php', '<?php // source');

function raw_get(int $port, string $target): string
{
    $client = stream_socket_client("tcp://127.0.0.1:{$port}", $errno, $errstr, 2);
    fwrite($client, "GET {$target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    $response = stream_get_contents($client);
    fclose($client);
    return substr($response, strpos($response, "\r\n\r\n") + 4);
}

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    $port = $pm->getFreePort();
    Assert::same(raw_get($port, '/static/a.txt'), 'public asset');
    Assert::same(raw_get($port, '/static/./a.txt'), 'public asset');
    // Outside the location the request handler answers; the file itself is never sent.
    Assert::same(raw_get($port, '/app.php'), 'dynamic');
    Assert::same(raw_get($port, '/static/../app.php'), 'dynamic');
    Assert::same(raw_get($port, '/static/%2e%2e/app.php'), 'dynamic');
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm, $root) {
    $http = new Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $http->set([
        'log_file' => '/dev/null',
        'enable_static_handler' => true,
        'document_root' => $root,
        'static_handler_locations' => ['/static'],
    ]);
    $http->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function (Request $request, Response $response) {
        $response->end('dynamic');
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
unlink($root . '/static/a.txt');
unlink($root . '/app.php');
rmdir($root . '/static');
rmdir($root);
?>
--EXPECT--
DONE
