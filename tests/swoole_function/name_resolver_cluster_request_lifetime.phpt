--TEST--
NameResolver: Cluster class-entry lookup stays valid across two requests on one interpreter
--SKIPIF--
<?php
if (!extension_loaded('swoole')) die('skip swoole required');
$php_cgi = getenv('TEST_PHP_CGI_EXECUTABLE');
if (!$php_cgi || !is_executable($php_cgi)) die('skip php-cgi (TEST_PHP_CGI_EXECUTABLE) not available');
?>
--FILE--
<?php
// One php-cgi process (PHP_FCGI_CHILDREN=0) serves exactly our two FastCGI requests
// on the same thread, then exits by itself via PHP_FCGI_MAX_REQUESTS=2.
function fcgi_len(int $n): string {
    return $n < 128 ? chr($n) : pack('N', $n | 0x80000000);
}
function fcgi_record(int $type, string $content): string {
    return pack('CCnnCC', 1, $type, 1, strlen($content), 0, 0) . $content;
}
function fcgi_params(array $pairs): string {
    $s = '';
    foreach ($pairs as $k => $v) {
        $s .= fcgi_len(strlen($k)) . fcgi_len(strlen($v)) . $k . $v;
    }
    return $s;
}
function read_exact($conn, int $n): ?string {
    $buf = '';
    while (strlen($buf) < $n) {
        $chunk = fread($conn, $n - strlen($buf));
        if ($chunk === false || $chunk === '') {
            return null;
        }
        $buf .= $chunk;
    }
    return $buf;
}
function fcgi_request(string $addr, string $script, float $connect_deadline): array {
    // Retry the connect: php-cgi binds only after module startup, so an immediate
    // connect races the bind and gets ECONNREFUSED.
    $conn = false;
    while (microtime(true) < $connect_deadline) {
        $conn = @stream_socket_client($addr, $errno, $errstr, 0.2);
        if ($conn) {
            break;
        }
        usleep(50000);
    }
    if (!$conn) {
        return ['', "connect failed: $errstr"];
    }
    stream_set_timeout($conn, 10);
    fwrite($conn, fcgi_record(1, pack('nCCCCC', 1, 0, 0, 0, 0, 0, 0)));
    fwrite($conn, fcgi_record(4, fcgi_params([
        'SCRIPT_FILENAME' => $script,
        'SCRIPT_NAME' => '/fixture',
        'REQUEST_METHOD' => 'GET',
        'SERVER_PROTOCOL' => 'HTTP/1.1',
        'REQUEST_URI' => '/',
    ])));
    fwrite($conn, fcgi_record(4, ''));
    fwrite($conn, fcgi_record(5, ''));
    $out = $err = '';
    while (($hdr = read_exact($conn, 8)) !== null) {
        $h = unpack('Cver/Ctype/nrid/nlen/Cpad/Cres', $hdr);
        $content = $h['len'] ? read_exact($conn, $h['len']) : '';
        if ($h['pad']) {
            read_exact($conn, $h['pad']);
        }
        if ($content === null) {
            break;
        }
        if ($h['type'] == 6) {
            $out .= $content;
        } elseif ($h['type'] == 7) {
            $err .= $content;
        } elseif ($h['type'] == 3) {
            break;
        }
    }
    fclose($conn);
    return [$out, $err];
}

$listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if (!$listener) {
    die("FAIL: cannot reserve a port: $errstr");
}
$addr = stream_socket_get_name($listener, false);
fclose($listener);
$marker = sys_get_temp_dir() . '/swoole_nr_cluster_' . getmypid() . '_' . uniqid();
putenv('SW_NR_CLUSTER_MARKER=' . $marker);
putenv('PHP_FCGI_CHILDREN=0');
putenv('PHP_FCGI_MAX_REQUESTS=2');
$cmd = escapeshellarg(getenv('TEST_PHP_CGI_EXECUTABLE')) . ' ' . getenv('TEST_PHP_EXTRA_ARGS')
    . ' -q -b ' . escapeshellarg($addr);
$proc = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
if (!is_resource($proc)) {
    die('FAIL: proc_open failed');
}
$script = __DIR__ . '/name_resolver_cluster_request_lifetime.inc';
[$out1, $err1] = fcgi_request($addr, $script, microtime(true) + 10);
[$out2, $err2] = fcgi_request($addr, $script, microtime(true) + 5);
// php-cgi exits on its own after the second request; terminate only as a backstop.
$deadline = microtime(true) + 10;
$status = proc_get_status($proc);
while ($status['running'] && microtime(true) < $deadline) {
    usleep(50000);
    $status = proc_get_status($proc);
}
$timedout = $status['running'];
if ($timedout) {
    proc_terminate($proc);
}
$close = proc_close($proc);
// proc_get_status reaps the exit status, so proc_close returns -1 afterwards.
$exit = $timedout ? $close : $status['exitcode'];
$stderr = stream_get_contents($pipes[2]);
fclose($pipes[1]);
fclose($pipes[2]);
@unlink($marker);
echo $out1, $out2;
if ($exit !== 0 || $timedout || $err1 !== '' || $err2 !== '') {
    echo 'EXIT ', $exit, $timedout ? " TIMEOUT\n" : "\n", $err1, $err2, $stderr;
}
?>
--EXPECT--
127.0.0.2
127.0.0.2