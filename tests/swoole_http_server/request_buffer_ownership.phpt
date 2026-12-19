--TEST--
swoole_http_server: BASE keeps large request data across coroutine suspension and pipelined reads
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Channel;

function readBody($socket): string
{
    $headers = stream_get_line($socket, 4096, "\r\n\r\n");
    Assert::same(preg_match('/Content-Length: (\d+)/i', $headers, $matches), 1);
    return stream_get_contents($socket, (int) $matches[1]);
}

function checkRequest($socket, int $size): void
{
    $body = random_bytes($size);
    $head = "POST /hold HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: " . strlen($body) . "\r\n\r\n";
    Assert::same(fwrite($socket, $head), strlen($head));
    Assert::same(stream_get_line($socket, 4096, "\r\n\r\n"), 'HTTP/1.1 100 Continue');
    for ($offset = 0; $offset < $size; $offset += $written) {
        $written = fwrite($socket, substr($body, $offset));
        Assert::greaterThan($written, 0);
    }
    Assert::same(readBody($socket), 'held');

    $next = str_repeat("x\0", 16 * 1024);
    $request = "POST /replace HTTP/1.1\r\nHost: localhost\r\nContent-Length: " . strlen($next) . "\r\n\r\n" . $next;
    $pipeline = $request . "GET /check HTTP/1.1\r\nHost: localhost\r\n\r\n";
    Assert::same(fwrite($socket, $pipeline), strlen($pipeline));
    Assert::same(readBody($socket), md5($request) . md5($next));
    Assert::same(readBody($socket), md5($head . $body) . md5($body));
}

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    $socket = stream_socket_client("tcp://127.0.0.1:{$pm->getFreePort()}");
    stream_set_timeout($socket, 5);
    checkRequest($socket, 48 * 1024);
    checkRequest($socket, 128 * 1024);
    fclose($socket);
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set(['worker_num' => 1, 'enable_coroutine' => true]);
    $server->on('WorkerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $resume = new Channel(1);
    $saved = new Channel(1);
    $server->on('Request', function ($request, $response) use ($resume, $saved) {
        switch ($request->server['request_uri']) {
            case '/hold':
                $response->end('held');
                $resume->pop(5);
                $saved->push($request);
                return;
            case '/replace':
                $resume->push(true);
                break;
            case '/check':
                $request = $saved->pop(5);
                break;
        }
        $response->end(md5($request->getData()) . md5($request->getContent()));
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
