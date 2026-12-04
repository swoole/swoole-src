--TEST--
swoole_http2_server: preserve repeated custom request headers
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
if (!function_exists('curl_version') || !(curl_version()['features'] & CURL_VERSION_HTTP2)) {
    die('skip cURL HTTP/2 support required');
}
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    $ch = curl_init("http://127.0.0.1:{$pm->getFreePort()}/");
    curl_setopt_array($ch, [
        CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 5,
        CURLOPT_HTTPHEADER => [
            'X-Test-Single: single',
            'X-Test-Repeated: first',
            'X-Test-Repeated: second',
            'X-Test-Repeated: third',
        ],
    ]);
    try {
        $result = json_decode(curl_exec($ch), true);
        Assert::same($result, ['single', ['first', 'second', 'third']]);
        echo "DONE\n";
    } finally {
        curl_close($ch);
        $pm->kill();
    }
};
$pm->childFunc = function () use ($pm) {
    $http = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $http->set(['worker_num' => 1, 'open_http2_protocol' => true, 'log_file' => '/dev/null']);
    $http->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function (Swoole\Http\Request $request, Swoole\Http\Response $response) {
        $response->end(json_encode([$request->header['x-test-single'], $request->header['x-test-repeated']]));
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
