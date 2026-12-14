--TEST--
swoole_http2_server: HTTP/1 and HTTP/2 share duplicate header storage rules
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_no_http2();
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/config.php';
require __DIR__ . '/../include/Assert.php';
require __DIR__ . '/../include/lib/src/ProcessManager.php';
require __DIR__ . '/../include/api/http2_request_trailer.php';

use SwooleTest\Assert;

class_alias(SwooleTest\ProcessManager::class, 'ProcessManager');

$headers = [
    'Host' => 'localhost',
    'X-Single' => 'single',
    'X-Repeated' => 'first',
    'x-repeated' => 'second',
    'X-REPEATED' => 'third',
    'Traceparent' => 'first',
    'traceparent' => 'second',
    'Accept' => 'application/json',
    'accept' => 'text/plain',
    'User-Agent' => 'first-agent',
    'user-agent' => 'last-agent',
    'Authorization' => 'Bearer first',
    'authorization' => 'Bearer last',
    'Accept-Encoding' => 'identity',
    'accept-encoding' => 'gzip',
    'Content-Type' => 'application/json',
    'content-type' => 'application/x-www-form-urlencoded',
    'Cookie' => 'a=1',
    'cookie' => 'b=2',
];
$expected = [
    'host' => 'localhost',
    'x-single' => 'single',
    'x-repeated' => ['first', 'second', 'third'],
    'traceparent' => ['first', 'second'],
    'accept' => 'text/plain',
    'user-agent' => 'last-agent',
    'authorization' => 'Bearer last',
    'accept-encoding' => 'gzip',
    'content-type' => 'application/x-www-form-urlencoded',
];

foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm, $headers, $expected) {
        try {
            Swoole\Coroutine\run(function () use ($pm, $headers, $expected) {
                $http1 = new Swoole\Coroutine\Http\Client('127.0.0.1', $pm->getFreePort());
                $http1->setHeaders($headers);
                $http2 = new Swoole\Coroutine\Http2\Client('127.0.0.1', $pm->getFreePort());
                Assert::true($http2->connect());
                foreach ([false, true] as $h2) {
                    for ($round = 0; $round < 2; $round++) {
                        if ($h2) {
                            $request = new Swoole\Http2\Request;
                            $request->method = 'POST';
                            $request->headers = $headers;
                            $request->data = 'one=1&two=2';
                            Assert::greaterThan($http2->send($request), 0);
                            $response = $http2->recv(3);
                            Assert::isInstanceOf($response, Swoole\Http2\Response::class);
                            Assert::same($response->statusCode, 200);
                            $data = $response->data;
                        } else {
                            Assert::true($http1->post('/', 'one=1&two=2'));
                            Assert::same($http1->statusCode, 200);
                            $data = $http1->body;
                        }
                        $result = json_decode($data, true, flags: JSON_THROW_ON_ERROR);
                        foreach ($expected as $name => $value) {
                            Assert::same($result['headers'][$name], $value, $name);
                        }
                        Assert::same($result['cookies'], ['a' => '1', 'b' => '2']);
                        Assert::same($result['post'], ['one' => '1', 'two' => '2']);
                        Assert::same($result['headers']['cookie'], $h2 ? 'a=1; b=2' : ['a=1', 'b=2']);
                    }
                }
                $http1->close();
                $http2->close();
            });
        } finally {
            $pm->kill();
        }
        echo "DONE\n";
    };
    $pm->childFunc = function () use ($pm, $mode) {
        http2_trailer_server($pm, $mode, function ($request, $response) {
            $response->end(json_encode([
                'headers' => $request->header,
                'cookies' => $request->cookie,
                'post' => $request->post,
            ]));
        }, ['open_http2_protocol' => true, 'http_compression' => false]);
    };
    $pm->childFirst();
    $pm->run();
}
?>
--EXPECT--
DONE
DONE
DONE
