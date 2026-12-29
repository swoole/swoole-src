--TEST--
swoole_http_client_coro: get twice
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_no_ssl();
skip_if_offline();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
use Swoole\Coroutine\Http\Client;

Assert::setThrowException(true);
Swoole\Coroutine\run(function () {
    $host = 'httpbin.io';
    $client = new Client($host, 443, true);
    $client->set(['timeout' => 5, 'ssl_host_name' => $host]);
    foreach (['first', 'second'] as $value) {
        Assert::true($client->get('/get?request=' . $value), $client->errMsg);
        Assert::same($client->getStatusCode(), 200);
        $body = json_decode($client->getBody(), true, 512, JSON_THROW_ON_ERROR);
        Assert::same($body['args']['request'], [$value]);
        Assert::true($client->close());
    }
});

?>
--EXPECT--
