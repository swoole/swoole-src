--TEST--
swoole_http_server: shared path metadata and status lines preserve HTTP/1 and HTTP/2 semantics
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
skip_if_no_http2();
?>
--FILE--
<?php
function check(bool $condition): void
{
    if (!$condition) {
        throw new RuntimeException('HTTP metadata or status changed');
    }
}

$paths = [
    ['/api/catalog/items?filter=plain', '/api/catalog/items', '/api/catalog/items'],
    ['/a+b?query=one+two', '/a+b', '/a b'],
    ['/a%2Fb', '/a%2Fb', '/a/b'],
    ['/%E4%B8%AD', '/%E4%B8%AD', '/中'],
    ['/a%00b', '/a%00b', "/a\0b"],
    ['/bad%zz%2', '/bad%zz%2', '/bad%zz%2'],
];
foreach ($paths as [$target, $uri, $decoded]) {
    $raw = "GET $target HTTP/1.1\r\nHost: localhost\r\n\r\n";
    foreach ([1, (int) (strlen($raw) / 2), strlen($raw) - 1] as $split) {
        $request = Swoole\Http\Request::create();
        check($request->parse(substr($raw, 0, $split)) === $split);
        check($request->parse(substr($raw, $split)) === strlen($raw) - $split);
        check($request->server['request_uri'] === $uri);
        check($request->server['path_info'] === $decoded);
        $request->server['path_info'][0] = '!';
        check($request->server['request_uri'] === $uri);
        unset($request);
    }
}

$process = new Swoole\Process(function (Swoole\Process $process) {
    $server = new Swoole\Http\Server('127.0.0.1', 0, SWOOLE_BASE);
    $server->set(['worker_num' => 1, 'enable_coroutine' => false, 'open_http2_protocol' => true,
        'http_compression' => false, 'log_file' => '/dev/null']);
    $server->on('workerStart', function ($server) use ($process) {
        $process->write((string) $server->port);
    });
    $server->on('request', function ($request, $response) {
        if (str_starts_with($request->server['request_uri'], '/status/')) {
            $response->status((int) substr($request->server['request_uri'], 8), $request->get['reason'] ?? '');
            $response->end('OK');
            return;
        }
        $uri = $request->server['request_uri'];
        $path = $request->server['path_info'];
        $request->server['path_info'][0] = '!';
        $uriUnchanged = $request->server['request_uri'] === $uri;
        $request->server['request_uri'][0] = '?';
        $response->end(json_encode([$uri, $path, $uriUnchanged, $request->server['path_info'][0] === '!']));
    });
    $server->start();
}, false, SOCK_STREAM);
$pid = $process->start();
check($pid > 0);
try {
    $process->setTimeout(5);
    $port = (int) $process->read();
    check($port > 0);
    Swoole\Coroutine\run(function () use ($port, $paths) {
        foreach ($paths as [$target, $uri, $decoded]) {
            $client = new Swoole\Coroutine\Http\Client('127.0.0.1', $port);
            check($client->get($target));
            check(json_decode($client->body, true) === [$uri, $decoded, true, true]);
            $client->close();
        }
        $client = new Swoole\Coroutine\Http2\Client('127.0.0.1', $port);
        check($client->connect());
        foreach ($paths as [$target, $uri, $decoded]) {
            $request = new Swoole\Http2\Request;
            $request->path = $target;
            check($client->send($request) > 0);
            $response = $client->recv();
            check($response !== false);
            check(json_decode($response->data, true) === [$uri, $decoded, true, true]);
        }
        $client->close();

        $statuses = [0 => 'OK', 200 => 'OK', 204 => 'No Content', 301 => 'Moved Permanently', 302 => 'Found',
            304 => 'Not Modified', 404 => 'Not Found', 500 => 'Internal Server Error',
            418 => "I'm a teapot", 599 => 'Unknown Status'];
        foreach ($statuses as $code => $reason) {
            foreach ([false, true] as $custom) {
                $socket = new Swoole\Coroutine\Client(SWOOLE_SOCK_TCP);
                check($socket->connect('127.0.0.1', $port));
                $target = "/status/$code" . ($custom ? '?reason=Application%20Reason' : '');
                $socket->send("GET $target HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                $wire = '';
                while (($chunk = $socket->recv()) !== '') {
                    check($chunk !== false);
                    $wire .= $chunk;
                }
                $expected = $custom ? 'Application Reason' : $reason;
                $wireCode = $code === 0 && !$custom ? 200 : $code;
                check(str_starts_with($wire, "HTTP/1.1 $wireCode $expected\r\n"));
                $socket->close();
            }
        }
    });
} finally {
    Swoole\Process::kill($pid, SIGTERM);
    Swoole\Process::wait();
}
echo "DONE\n";
?>
--EXPECT--
DONE
