--TEST--
swoole_http2_server: an array header with more values than the HeaderSet reserve is sent completely
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_no_nghttp();
?>
--FILE--
<?php
use Swoole\Http\Request;
use Swoole\Http\Response;
use Swoole\Http\Server;
use SwooleTest\ChildProcess;

require __DIR__ . '/../include/bootstrap.php';

const VALUE_COUNT = 64;

$pm = new ProcessManager();
$pm->parentFunc = function ($pid) use ($pm) {
    $proc = ChildProcess::exec("nghttp -nv -t 1s http://127.0.0.1:{$pm->getFreePort()}/");
    $output = '';
    while ($line = $proc->read()) {
        $output .= $line;
        if (str_contains($line, 'send GOAWAY frame')) {
            break;
        }
    }
    Assert::contains($output, ':status: 200');
    for ($i = 0; $i < VALUE_COUNT; $i++) {
        Assert::contains($output, "test-value: v{$i}\n");
    }
    $pm->kill();
};
$pm->childFunc = function () use ($pm) {
    $http = new Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $http->set([
        'worker_num' => 1,
        'log_file' => '/dev/null',
        'open_http2_protocol' => true,
    ]);
    $http->on('workerStart', function ($serv, $wid) use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function (Request $request, Response $response) {
        $values = [];
        for ($i = 0; $i < VALUE_COUNT; $i++) {
            $values[] = "v{$i}";
        }
        $response->header('test-value', $values);
        $response->end('OK');
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
