--TEST--
swoole_http_server/static_handler: request target without a leading slash must not reach a sibling of the document root
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Http\Request;
use Swoole\Http\Response;
use Swoole\Http\Server;

$doc1_root = sys_get_temp_dir() . '/swoole-static-target-' . bin2hex(random_bytes(8));
$doc2_root = $doc1_root . '2';
mkdir($doc1_root);
mkdir($doc2_root);
file_put_contents($doc1_root . '/public.txt', 'public');
file_put_contents($doc2_root . '/uuid.txt', uniqid());

$cleanup_fn = function () use ($doc1_root, $doc2_root) {
    unlink($doc1_root . '/public.txt');
    unlink($doc2_root . '/uuid.txt');
    rmdir($doc1_root);
    rmdir($doc2_root);
};
$startup_pid = getmypid();
register_shutdown_function(function () use ($cleanup_fn, $startup_pid) {
    if (getmypid() === $startup_pid) {
        $cleanup_fn();
    }
});

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm, $doc2_root) {
    $secret = file_get_contents($doc2_root . '/uuid.txt');
    // HTTP clients normalize the request target, so send the raw request line ourselves.
    foreach (["2/uuid.txt", "%32/uuid.txt", "/public.txt"] as $target) {
        $socket = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort());
        stream_set_timeout($socket, 3);
        $request = "GET {$target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        Assert::same(fwrite($socket, $request), strlen($request));
        $response = stream_get_contents($socket);
        Assert::false(stream_get_meta_data($socket)['timed_out']);
        fclose($socket);
        Assert::notContains($response, $secret);
        [$header, $body] = explode("\r\n\r\n", $response, 2);
        if ($target === '/public.txt') {
            Assert::same($body, 'public');
        } else {
            // Left to the application: either dispatched or rejected by the request parser, never served as a file.
            Assert::true($body === 'dynamic' || str_starts_with($header, 'HTTP/1.1 400'), $header);
        }
    }
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm, $doc1_root) {
    $http = new Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $http->set([
        'log_file' => '/dev/null',
        'enable_static_handler' => true,
        'document_root' => $doc1_root,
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
?>
--EXPECT--
DONE
