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
mkdir($root . '/static/images', 0755, true);
file_put_contents($root . '/static/index.html', 'directory index');
file_put_contents($root . '/static/a.txt', 'public asset');
file_put_contents($root . '/app.php', '<?php // source');
file_put_contents($root . '/static-secret.php', '<?php // sibling');

function raw_get(int $port, string $target): array
{
    $client = stream_socket_client("tcp://127.0.0.1:{$port}", $errno, $errstr, 2);
    fwrite($client, "GET {$target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    // A static 404 keeps the connection open, so read by Content-Length instead of until EOF.
    $headers = stream_get_line($client, 8192, "\r\n\r\n");
    preg_match('/Content-Length: (\d+)/i', $headers, $matches);
    $body = stream_get_contents($client, (int) $matches[1]);
    fclose($client);
    return [(int) explode(' ', $headers, 3)[1], $body];
}

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    $port = $pm->getFreePort();
    Assert::same(raw_get($port, '/static/a.txt'), [200, 'public asset']);
    Assert::same(raw_get($port, '/static/./a.txt'), [200, 'public asset']);
    Assert::same(raw_get($port, '/static/images/../a.txt'), [200, 'public asset']);
    Assert::same(raw_get($port, '/static/'), [200, 'directory index']);
    Assert::same(raw_get($port, '/static/images/../'), [200, 'directory index']);
    Assert::same(raw_get($port, '/static/missing.txt')[0], 404);
    // Outside the location the request handler answers; the file itself is never sent.
    Assert::same(raw_get($port, '/app.php'), [200, 'dynamic']);
    Assert::same(raw_get($port, '/static/../app.php'), [200, 'dynamic']);
    Assert::same(raw_get($port, '/static/%2e%2e/app.php'), [200, 'dynamic']);
    // A location without a trailing slash still ends at a path boundary.
    Assert::same(raw_get($port, '/static?v=1'), raw_get($port, '/static'));
    Assert::same(raw_get($port, '/static-secret.php'), [200, 'dynamic']);
    Assert::same(raw_get($port, '/static/../static-secret.php'), [200, 'dynamic']);
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm, $root) {
    $http = new Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $http->set([
        'log_file' => '/dev/null',
        'enable_static_handler' => true,
        'document_root' => $root,
        'static_handler_locations' => ['/static', '/static/images/'],
        'http_index_files' => ['index.html'],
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
unlink($root . '/static/index.html');
unlink($root . '/static/a.txt');
unlink($root . '/app.php');
unlink($root . '/static-secret.php');
rmdir($root . '/static/images');
rmdir($root . '/static');
rmdir($root);
?>
--EXPECT--
DONE
