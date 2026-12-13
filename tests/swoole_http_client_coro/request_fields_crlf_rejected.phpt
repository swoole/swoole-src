--TEST--
swoole_http_client_coro: CR, LF and NUL in request fields are rejected before anything is sent
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Http\Client;

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Swoole\Coroutine\run(function () use ($pm) {
        $injected = "x\r\nX-Injected: yes";
        $cases = [
            'method' => fn (Client $c) => $c->setMethod("GET /x HTTP/1.1\r\nX-Injected: yes\r\nFOO"),
            'header value' => fn (Client $c) => $c->setHeaders(['X-A' => $injected]),
            'header name' => fn (Client $c) => $c->setHeaders(["X-B\r\nX-Injected: yes" => 'v']),
            'host header' => fn (Client $c) => $c->setHeaders(['Host' => $injected]),
            'header nul' => fn (Client $c) => $c->setHeaders(['X-C' => "a\0b"]),
            'cookie name' => fn (Client $c) => $c->setCookies(["k\r\nX-Injected: yes" => 'v']),
            'multipart name' => fn (Client $c) => $c->addData('d', "n\"\r\nX-Injected: yes"),
            'multipart filename' => fn (Client $c) => $c->addData('d', 'n', 'text/plain', "f\r\nX-Injected: yes"),
            'multipart type' => fn (Client $c) => $c->addData('d', 'n', "text/plain\r\nX-Injected: yes", 'f'),
            'multipart field' => function (Client $c) { $c->addData('d', 'n'); $c->setData(["k\r\nX-Injected: yes" => 'v']); },
        ];
        foreach ($cases as $name => $prepare) {
            $client = new Client('127.0.0.1', $pm->getFreePort());
            $client->set(['timeout' => 3]);
            $prepare($client);
            try {
                $client->execute('/');
                echo "$name: NOT THROWN\n";
            } catch (Swoole\Coroutine\Http\Client\Exception $e) {
                Assert::same($e->getCode(), SWOOLE_ERROR_INVALID_PARAMS);
            }
            $client->close();
        }
        $client = new Client('127.0.0.1', $pm->getFreePort());
        $client->set(['timeout' => 3]);
        try {
            $client->execute("/p HTTP/1.1\r\nX-Injected: yes\r\nBAR");
            echo "path: NOT THROWN\n";
        } catch (Swoole\Coroutine\Http\Client\Exception $e) {
            Assert::same($e->getCode(), SWOOLE_ERROR_INVALID_PARAMS);
        }
        // Nothing reached the server, and a clean request still works.
        Assert::true($client->get('/count'));
        Assert::same($client->body, '0');
        $pm->kill();
        echo "DONE\n";
    });
};
$pm->childFunc = function () use ($pm) {
    $http = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $http->set(['worker_num' => 1, 'log_file' => '/dev/null']);
    $http->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $injected = 0;
    $http->on('request', function ($request, $response) use (&$injected) {
        if ($request->server['request_uri'] === '/count') {
            $response->end((string) $injected);
            return;
        }
        $injected++;
        $response->end('x');
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
