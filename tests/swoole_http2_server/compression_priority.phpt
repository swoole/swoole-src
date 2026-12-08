--TEST--
swoole_http2_server: http_compression_priority controls tie breaking
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_constant_not_defined('SWOOLE_HAVE_ZLIB');
skip_if_function_not_exist('curl_init');
skip_if_curl_no_http2();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/http_compression_priority_fixture.inc';

$pm             = new ProcessManager();
$pm->parentFunc = function () use ($pm) {
    try {
        http_compression_priority_assert($pm->getFreePort(), true);
    } finally {
        $pm->kill();
    }
};
$pm->childFunc  = function () use ($pm) {
    $http = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE, SWOOLE_SOCK_TCP);
    $http->set([
        'worker_num'                => 1,
        'log_file'                  => '/dev/null',
        'open_http2_protocol'       => true,
        'http_compression'          => true,
        'http_compression_priority' => ['gzip', 'br', 'zstd'],
    ]);
    $http->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function ($request, $response) {
        http_compression_priority_response($request, $response);
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
