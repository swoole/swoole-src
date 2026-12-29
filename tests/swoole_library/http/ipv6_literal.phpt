--TEST--
swoole_library/http: connect to an IPv6 literal and preserve the HTTP Host header
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_no_ipv6();
skip_if_function_not_exist('Swoole\Coroutine\Http\request_with_http_client');
?>
--FILE--
<?php
require __DIR__ . '/../../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http\Server;
use SwooleTest\Assert;

use function Swoole\Coroutine\Http\request_with_http_client;

Assert::setThrowException(true);
Coroutine\run(function () {
    $server = new Server('::1', 0);
    $server->handle('/echo', fn ($request, $response) => $response->end($request->header['host']));
    Coroutine::create(fn () => $server->start());
    $authority = '[::1]:' . $server->port;
    $url = 'http://' . $authority . '/echo';
    try {
        $options = ['timeout' => 2];
        Assert::same(request_with_http_client($url, 'GET', options: $options)->getBody(), $authority);
        foreach (['Host', 'host', 'HOST'] as $name) {
            $response = request_with_http_client($url, 'GET', options: $options, headers: [$name => 'example.test']);
            Assert::same($response->getBody(), 'example.test');
        }
    } finally {
        $server->shutdown();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
