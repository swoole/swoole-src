--TEST--
swoole_http_server: Response::create() refuses a request that already has a response
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;
use Swoole\Http\Request;
use Swoole\Http\Response;
use function Swoole\Coroutine\run;

run(function () {
    $socket = new Socket(AF_INET, SOCK_STREAM, 0);
    $request = Request::create();
    $raw = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    Assert::eq($request->parse($raw), strlen($raw));

    $response = Response::create([$socket, $request]);
    Assert::isInstanceOf($response, Response::class);

    try {
        Response::create([$socket, $request]);
        Assert::true(false, 'a second response must not bind to the same request');
    } catch (Swoole\Exception $e) {
        Assert::same($e->getCode(), SWOOLE_ERROR_INVALID_PARAMS);
    }

    // Releasing in this order used to free the context while the second response still pointed at it.
    unset($response);
    unset($request);

    // Opposite release order.
    $request = Request::create();
    Assert::eq($request->parse($raw), strlen($raw));
    $response = Response::create([$socket, $request]);
    try {
        Response::create([$socket, $request]);
        Assert::true(false, 'a second response must not bind to the same request');
    } catch (Swoole\Exception $e) {
        Assert::same($e->getCode(), SWOOLE_ERROR_INVALID_PARAMS);
    }
    unset($request);
    unset($response);

    // Once the first response is released, the request may be bound again.
    $request = Request::create();
    Assert::eq($request->parse($raw), strlen($raw));
    $response = Response::create([$socket, $request]);
    unset($response);
    $response = Response::create([$socket, $request]);
    Assert::isInstanceOf($response, Response::class);
    unset($response);
    unset($request);
    echo "DONE\n";
});
?>
--EXPECT--
DONE
