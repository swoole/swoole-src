--TEST--
swoole_http2_client_coro: get with http_proxy
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc';
skip_if_offline();
skip_if_no_http_proxy();
?>
--FILE--
<?php
require __DIR__ . '/../include/config.php';
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine\Http2\Client;
use Swoole\Http2\Request;
use SwooleTest\Assert;

Co\run(function () {
    $domain = 'httpbingo.org';
    $c = new Client($domain, 443, true);
    $c->set([
        'timeout' => 10,
        'ssl_host_name' => $domain,
        'http_proxy_host' => HTTP_PROXY_HOST,
        'http_proxy_port' => HTTP_PROXY_PORT,
    ]);
    Assert::true($c->connect(), "connect failed: {$c->errCode} {$c->errMsg}");
    $r = new Request();
    $r->method = 'GET';
    $r->path = '/redirect-to?url=%2Fget&status_code=301';
    $r->headers = [
        'host' => $domain,
        'user-agent' => 'swoole-http2-client',
    ];
    Assert::greaterThan($c->send($r), 0, "send failed: {$c->errCode} {$c->errMsg}");
    $response = $c->recv();
    Assert::isInstanceOf($response, Swoole\Http2\Response::class, "recv failed: {$c->errCode} {$c->errMsg}");
    Assert::same($response->statusCode, 301);
    Assert::same($response->headers['location'] ?? null, '/get');
});
?>
--EXPECT--
