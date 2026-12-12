--TEST--
swoole_http_server: vector header validation preserves values and warning precedence
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
function check(bool $condition): void
{
    if (!$condition) {
        throw new RuntimeException('Header validation changed');
    }
}

$process = new Swoole\Process(function (Swoole\Process $process) {
    $server = new Swoole\Http\Server('127.0.0.1', 0, SWOOLE_BASE);
    $server->set(['worker_num' => 1, 'enable_coroutine' => false,
        'http_compression' => false, 'log_file' => '/dev/null']);
    $server->on('workerStart', function ($server) use ($process) {
        $process->write($server->port . "\n");
    });
    $server->on('request', function ($request, $response) use ($process) {
        $warnings = [];
        set_error_handler(function ($severity, $message) use (&$warnings) {
            $warnings[] = $message;
            return true;
        });
        try {
            $response->header('X-Test', base64_decode($request->get['value']));
            $response->end('OK');
        } finally {
            restore_error_handler();
        }
        $process->write(json_encode($warnings) . "\n");
    });
    $server->start();
}, false, SOCK_STREAM);
$pid = $process->start();
check($pid > 0);
try {
    $process->setTimeout(5);
    $port = (int) $process->read();
    check($port > 0);
    Swoole\Coroutine\run(function () use ($process, $port) {
        $client = new Swoole\Coroutine\Http\Client('127.0.0.1', $port);
        $client->set(['timeout' => 5]);
        $cases = [];
        foreach ([1, 15, 16, 17, 31, 32, 63, 64, 128, 255, 256, 1024] as $length) {
            $cases[] = [str_repeat('a', $length), null];
        }
        foreach ([0, 15, 16, 31, 64, 255] as $prefix) {
            foreach (["\r", "\n", "\0"] as $invalid) {
                $cases[] = [str_repeat('a', $prefix) . $invalid . 'suffix',
                    $invalid === "\0" ? 'Header may not contain NUL bytes'
                        : 'Header may not contain more than a single header, new line detected'];
            }
            $cases[] = [str_repeat('a', $prefix) . "\0x\rsuffix", 'Header may not contain NUL bytes'];
            $cases[] = [str_repeat('a', $prefix) . "\rx\0suffix",
                'Header may not contain more than a single header, new line detected'];
        }
        foreach ($cases as [$value, $warning]) {
            check($client->get('/?value=' . urlencode(base64_encode($value))));
            check($client->statusCode === 200 && $client->body === 'OK');
            $record = '';
            while (!str_ends_with($record, "\n")) {
                $chunk = $process->read();
                check(is_string($chunk) && $chunk !== '');
                $record .= $chunk;
            }
            $warnings = json_decode($record, true);
            if ($warning === null) {
                check($warnings === [] && $client->headers['x-test'] === $value);
            } else {
                check(count($warnings) === 1 && str_ends_with($warnings[0], $warning));
                check(!isset($client->headers['x-test']));
            }
        }
        $client->close();
    });
} finally {
    Swoole\Process::kill($pid, SIGTERM);
    Swoole\Process::wait();
}
echo "DONE\n";
?>
--EXPECT--
DONE
