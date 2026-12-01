--TEST--
NameResolver: PHP resolvers are removed before FastCGI request-heap teardown
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_function_not_exist('proc_open');
skip_if_function_not_exist('stream_socket_server');

// The bug needs two requests served by ONE php-cgi process; a fresh process
// per request (plain CGI or CLI) cannot observe the registry surviving teardown.
$suffix = PHP_OS_FAMILY === 'Windows' ? '.exe' : '';
foreach ([
    getenv('TEST_PHP_CGI_EXECUTABLE') ?: null,
    PHP_BINDIR . "/php-cgi$suffix",
    dirname(PHP_BINARY) . "/php-cgi$suffix",
    (getenv('TEST_PHP_SRCDIR') ?: '') . "/sapi/cgi/php-cgi$suffix",
] as $c) {
    if ($c && $c !== 'auto' && is_file($c) && (PHP_OS_FAMILY === 'Windows' || is_executable($c))) {
        return; // found
    }
}
skip('php-cgi is required to serve two requests in one process');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

function find_php_cgi(): ?string
{
    $suffix = PHP_OS_FAMILY === 'Windows' ? '.exe' : '';
    foreach ([
        getenv('TEST_PHP_CGI_EXECUTABLE') ?: null,
        PHP_BINDIR . "/php-cgi$suffix",
        dirname(PHP_BINARY) . "/php-cgi$suffix",
        (getenv('TEST_PHP_SRCDIR') ?: '') . "/sapi/cgi/php-cgi$suffix",
    ] as $c) {
        if ($c && $c !== 'auto' && is_file($c) && (PHP_OS_FAMILY === 'Windows' || is_executable($c))) {
            return realpath($c) ?: $c;
        }
    }
    return null;
}

function reserve_port(): int
{
    $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if (!$server) {
        throw new RuntimeException("cannot reserve a port: $errstr");
    }
    $name = stream_socket_get_name($server, false);
    fclose($server);
    return (int) substr($name, strrpos($name, ':') + 1);
}

function fcgi_len(int $n): string
{
    return $n < 128 ? chr($n) : pack('N', $n | 0x80000000);
}

function fcgi_record(int $type, string $body): string
{
    $pad = (8 - strlen($body) % 8) % 8;
    return pack('CCnnCC', 1, $type, 1, strlen($body), $pad, 0) . $body . str_repeat("\0", $pad);
}

function fcgi_params(array $params): string
{
    $out = '';
    foreach ($params as $k => $v) {
        $k = (string) $k;
        $v = (string) $v;
        $out .= fcgi_len(strlen($k)) . fcgi_len(strlen($v)) . $k . $v;
    }
    return $out;
}

// One FastCGI request over a fresh connection; returns [stdout, stderr, appStatus].
function fcgi_call(string $addr, array $params): array
{
    $sock = @stream_socket_client("tcp://$addr", $errno, $errstr, 5);
    if (!$sock) {
        throw new RuntimeException("cannot connect to php-cgi at $addr: $errstr");
    }
    stream_set_timeout($sock, 10);

    $send = function (string $data) use ($sock) {
        while ($data !== '') {
            $n = fwrite($sock, $data);
            if (!$n) {
                throw new RuntimeException('cannot write to php-cgi');
            }
            $data = substr($data, $n);
        }
    };
    $read = function (int $n) use ($sock): string {
        $buf = '';
        while (strlen($buf) < $n) {
            $chunk = fread($sock, $n - strlen($buf));
            if ($chunk === false || $chunk === '') {
                if (feof($sock)) {
                    throw new RuntimeException('php-cgi closed the connection');
                }
                if (!empty(stream_get_meta_data($sock)['timed_out'])) {
                    throw new RuntimeException('php-cgi read timeout');
                }
                continue;
            }
            $buf .= $chunk;
        }
        return $buf;
    };

    try {
        $send(fcgi_record(1, pack('nC', 1, 0) . str_repeat("\0", 5))); // BEGIN_REQUEST: responder, no keep-alive
        $send(fcgi_record(4, fcgi_params($params)));                  // PARAMS
        $send(fcgi_record(4, ''));                                    // PARAMS end
        $send(fcgi_record(5, ''));                                    // STDIN end

        $stdout = $stderr = '';
        while (true) {
            $h = unpack('Cver/Ctype/nrid/nlen/Cpad/Cres', $read(8));
            $body = $h['len'] ? $read($h['len']) : '';
            if ($h['pad']) {
                $read($h['pad']);
            }
            if ($h['type'] === 6) {
                $stdout .= $body;
            } elseif ($h['type'] === 7) {
                $stderr .= $body;
            } elseif ($h['type'] === 3) {
                if (strlen($body) < 8) {
                    throw new RuntimeException('invalid END_REQUEST record');
                }
                return [$stdout, $stderr, unpack('Nstatus', $body)['status']];
            }
        }
    } finally {
        fclose($sock);
    }
}

function fcgi_body(string $stdout): string
{
    $p = strpos($stdout, "\r\n\r\n");
    return trim($p === false ? $stdout : substr($stdout, $p + 4));
}

function parse_response(string $stdout, int $appStatus, string $phase): array
{
    if ($appStatus !== 0) {
        throw new RuntimeException("request $phase returned appStatus=$appStatus: " . fcgi_body($stdout));
    }
    $body = fcgi_body($stdout);
    if (!preg_match('/^phase=(\d+) pid=(\d+) resolved=(\S+)$/', $body, $m)) {
        throw new RuntimeException("unexpected response for phase $phase: " . var_export($body, true));
    }
    return ['phase' => (int) $m[1], 'pid' => (int) $m[2], 'resolved' => $m[3]];
}

$cgi = find_php_cgi();
if ($cgi === null) {
    throw new RuntimeException('php-cgi was not found');
}
$handler = realpath(__DIR__ . '/name_resolver_fastcgi_request.inc');
$port = reserve_port();
$addr = "127.0.0.1:$port";

// Replay the runner's flags so php-cgi loads the same swoole module; relative
// paths resolve because proc_open inherits the runner's cwd (the repo root).
$extra = trim((string) getenv('TEST_PHP_EXTRA_ARGS'));
$command = escapeshellarg($cgi) . ($extra === '' ? '' : ' ' . $extra)
    . ' -d report_memleaks=1 -d cgi.force_redirect=0 -d extension=swoole.so -d max_execution_time=0'
    . ' -b ' . escapeshellarg($addr);

$stdoutFile = tempnam(sys_get_temp_dir(), 'sw-fcgi-out-');
$stderrFile = tempnam(sys_get_temp_dir(), 'sw-fcgi-err-');
putenv('PHP_FCGI_CHILDREN=0');      // single process serves every request itself
putenv('PHP_FCGI_MAX_REQUESTS=2');  // ...and exits cleanly after the two requests

$process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['file', $stdoutFile, 'w'], 2 => ['file', $stderrFile, 'w']], $pipes);
if (!is_resource($process)) {
    @unlink($stdoutFile);
    @unlink($stderrFile);
    throw new RuntimeException("cannot start php-cgi: $command");
}
fclose($pipes[0]);

sleep(3);
try {
    $common = [
        'GATEWAY_INTERFACE' => 'CGI/1.1',
        'SERVER_PROTOCOL' => 'HTTP/1.1',
        'REQUEST_METHOD' => 'GET',
        'SCRIPT_FILENAME' => $handler,
        'SCRIPT_NAME' => '/name_resolver_fastcgi_request.inc',
        'REDIRECT_STATUS' => '1',
    ];

    [$out, , $status] = fcgi_call($addr, $common + ['QUERY_STRING' => 'phase=1']);
    $first = parse_response($out, $status, '1');
    Assert::same($first['resolved'], '127.0.0.77', 'first request must use the registered PHP resolver');

    [$out, , $status] = fcgi_call($addr, $common + ['QUERY_STRING' => 'phase=2']);
    $second = parse_response($out, $status, '2');
    Assert::same($second['resolved'], '127.0.0.1', 'second request must fall back to the system resolver');
    Assert::same($second['pid'], $first['pid'], 'both requests must be served by the same php-cgi process');

    $deadline = microtime(true) + 10;
    do {
        $st = proc_get_status($process);
        if (!$st['running']) {
            break;
        }
        usleep(10000);
    } while (microtime(true) < $deadline);
    if ($st['running']) {
        proc_terminate($process, 9);
        throw new RuntimeException('php-cgi did not exit after two requests');
    }
    Assert::false($st['signaled'], 'php-cgi was killed by signal ' . $st['termsig']);
    Assert::same($st['exitcode'], 0, 'php-cgi must shut down normally');

    $stderr = (string) file_get_contents($stderrFile);
    Assert::true(
        !preg_match('/Freeing \S+ \(\d+ bytes\)|memory leaks detected|SIGSEGV|Segmentation fault/i', $stderr),
        "php-cgi reported a request-shutdown problem:\n$stderr"
    );

    echo "DONE\n";
} catch (Throwable $e) {
    throw new RuntimeException($e->getMessage() . "\nphp-cgi stderr:\n" . (string) @file_get_contents($stderrFile), 0, $e);
} finally {
    if (is_resource($process)) {
        @proc_terminate($process, 9);
        @proc_close($process);
    }
    @unlink($stdoutFile);
    @unlink($stderrFile);
    putenv('PHP_FCGI_CHILDREN');
    putenv('PHP_FCGI_MAX_REQUESTS');
}
?>
--EXPECT--
DONE