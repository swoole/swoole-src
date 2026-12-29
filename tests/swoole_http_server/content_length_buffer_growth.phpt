--TEST--
swoole_http_server: a declared Content-Length does not reserve the request buffer before the body arrives
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

const BODY_LENGTH = 2000000;
const WAITING_REQUESTS = 20;

function http_exchange($client, string $request): string
{
    fwrite($client, $request);
    $response = '';
    while (!str_contains($response, "\r\n\r\n") || !preg_match('/\r\n\r\n\d+:\d+$/', $response)) {
        $chunk = fread($client, 8192);
        if ($chunk === false || $chunk === '') {
            break;
        }
        $response .= $chunk;
    }
    return substr($response, strpos($response, "\r\n\r\n") + 4);
}

$pm = new ProcessManager;
$pm->parentFunc = function ($pid) use ($pm) {
    $connect = function () use ($pm) {
        $client = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort(), $errno, $errstr, 5);
        Assert::notEmpty($client);
        stream_set_timeout($client, 10);
        return $client;
    };
    $probe = $connect();
    $get = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    [$before] = explode(':', http_exchange($probe, $get));

    // requests that announce a body and have not sent any of it yet
    $waiting = [];
    for ($i = 0; $i < WAITING_REQUESTS; $i++) {
        $waiting[] = $client = $connect();
        fwrite($client, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: " . BODY_LENGTH . "\r\n\r\n");
    }
    usleep(300000);
    [$after] = explode(':', http_exchange($probe, $get));
    // each of them holds its initial buffer, not the 2 MB it announced
    Assert::lessThan((int) $after - (int) $before, WAITING_REQUESTS * BODY_LENGTH / 8);

    // the body is still received in full once it arrives
    [, $length] = explode(':', http_exchange($waiting[0], str_repeat('b', BODY_LENGTH)));
    Assert::same((int) $length, BODY_LENGTH);

    echo "DONE\n";
    $pm->kill();
};
$pm->childFunc = function () use ($pm) {
    $http = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $http->set(['worker_num' => 1, 'log_file' => '/dev/null']);
    $http->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $http->on('request', function (Swoole\Http\Request $request, Swoole\Http\Response $response) {
        $response->end(memory_get_usage() . ':' . strlen((string) $request->getContent()));
    });
    $http->start();
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
