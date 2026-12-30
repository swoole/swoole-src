--TEST--
swoole_http_server: a buffer grown by a request body does not raise the header size limit of the next request
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

const BODY_LENGTH = 1900000;

// Status codes of the responses to a large POST followed, in the same write, by a GET with $header_bytes of headers.
function pipelined_statuses(int $port, int $header_bytes, string $extra_header = ''): array
{
    $client = stream_socket_client('tcp://127.0.0.1:' . $port, $errno, $errstr, 5);
    Assert::notEmpty($client);
    stream_set_timeout($client, 5);
    $request = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: " . BODY_LENGTH . "\r\n\r\n" . str_repeat('b', BODY_LENGTH)
        . "GET / HTTP/1.1\r\nHost: localhost\r\n{$extra_header}X-Fill: " . str_repeat('h', $header_bytes) . "\r\n\r\n";
    // the server may close before everything is written
    @fwrite($client, $request);
    $response = '';
    while (substr_count($response, "HTTP/1.1 ") < 2) {
        $chunk = fread($client, 8192);
        if ($chunk === false || $chunk === '') {
            break;
        }
        $response .= $chunk;
    }
    fclose($client);
    preg_match_all('#HTTP/1\.1 (\d+)#', $response, $matches);
    return array_map('intval', $matches[1]);
}

foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function ($pid) use ($pm) {
        // A header block above the limit is refused, as it is on a new connection. The server closes at once,
        // so the 400 and, in process mode, the first response may not reach the client.
        $statuses = pipelined_statuses($pm->getFreePort(), 100000);
        Assert::lessThanEq(count(array_keys($statuses, 200)), 1);
        Assert::isEmpty(array_diff($statuses, [200, 400]));
        // the same with a declared length at the top of the 64-bit range
        $statuses = pipelined_statuses($pm->getFreePort(), 100000, "Content-Length: 18446744073709551615\r\n");
        Assert::lessThanEq(count(array_keys($statuses, 200)), 1);
        Assert::isEmpty(array_diff($statuses, [200, 400, 413]));
        // one inside the limit is still served after a large body
        Assert::same(pipelined_statuses($pm->getFreePort(), 60000), [200, 200]);
        $pm->kill();
    };
    $pm->childFunc = function () use ($pm, $mode) {
        $http = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), $mode);
        $http->set(['worker_num' => 1, 'log_file' => '/dev/null']);
        $http->on('start', function () use ($pm) {
            $pm->wakeup();
        });
        $http->on('request', function (Swoole\Http\Request $request, Swoole\Http\Response $response) {
            $response->end('OK');
        });
        $http->start();
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
