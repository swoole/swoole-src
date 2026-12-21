--TEST--
swoole_http_server: default response headers preserve overrides, lengths and Date cache expiry
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    try {
        Swoole\Coroutine\run(function () use ($pm) {
            $fetch = function (string $path, string $method = 'GET') use ($pm): array {
                $client = new Swoole\Coroutine\Client(SWOOLE_SOCK_TCP);
                Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 3));
                $client->send("$method $path HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
                $packet = '';
                while (($end = strpos($packet, "\r\n\r\n")) === false) {
                    $part = $client->recv(3);
                    Assert::true(is_string($part) && $part !== '');
                    $packet .= $part;
                }
                $lines = explode("\r\n", substr($packet, 0, $end));
                Assert::same(array_shift($lines), 'HTTP/1.1 200 OK');
                $headers = [];
                foreach ($lines as $line) {
                    [$name, $value] = explode(':', $line, 2);
                    $name = strtolower($name);
                    Assert::false(isset($headers[$name]), 'duplicate header: ' . $name);
                    $headers[$name] = trim($value);
                }
                $body = substr($packet, $end + 4);
                $length = $method === 'HEAD' ? 0 : (int) $headers['content-length'];
                while (strlen($body) < $length) {
                    $part = $client->recv(3);
                    Assert::true(is_string($part) && $part !== '');
                    $body .= $part;
                }
                $client->close();
                return [$headers, $body];
            };
            [$first] = $fetch('/empty');
            Assert::same($first['content-length'], '0');
            Assert::same($first['connection'], 'keep-alive');
            Assert::same($first['content-type'], 'text/html');
            foreach (['/body', '/type', '/connection', '/both', '/date'] as $path) {
                [$headers, $body] = $fetch($path);
                Assert::same($headers['content-length'], '1234');
                Assert::same($body, str_repeat('x', 1234));
                Assert::same($headers['content-type'], in_array($path, ['/type', '/both']) ? 'application/custom' : 'text/html');
                Assert::same($headers['connection'], in_array($path, ['/connection', '/both']) ? 'close' : 'keep-alive');
                if ($path === '/date') {
                    Assert::same($headers['date'], 'Mon, 01 Jan 2024 00:00:00 GMT');
                }
            }
            [$head, $body] = $fetch('/body', 'HEAD');
            Assert::same($head['content-length'], '1234');
            Assert::same($body, '');
            Swoole\Coroutine::sleep(1.1);
            [$later] = $fetch('/empty');
            Assert::true(strtotime($later['date']) > strtotime($first['date']));
            Assert::true(abs(time() - strtotime($later['date'])) <= 2);
        });
    } finally {
        $pm->kill();
    }
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set(['log_file' => '/dev/null', 'http_compression' => false]);
    $server->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $server->on('Request', function ($request, $response) {
        $path = $request->server['request_uri'];
        if (in_array($path, ['/type', '/both'])) {
            $response->header('Content-Type', 'application/custom');
        }
        if (in_array($path, ['/connection', '/both'])) {
            $response->header('Connection', 'close');
        }
        if ($path === '/date') {
            $response->header('Date', 'Mon, 01 Jan 2024 00:00:00 GMT');
        }
        if ($request->server['request_method'] === 'HEAD') {
            $response->header('Content-Length', '1234');
            $response->end();
            return;
        }
        $response->end($path === '/empty' ? '' : str_repeat('x', 1234));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
