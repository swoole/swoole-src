--TEST--
NameResolver: Cluster class-entry lookup stays valid across two requests on one interpreter
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_function_not_exist('proc_open');
skip_if_function_not_exist('stream_socket_server');
skip_if_no_php_cgi();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/fastcgi_client.php';

$listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
Assert::assert(is_resource($listener), "cannot reserve a port: $errstr");
$address = stream_socket_get_name($listener, false);
fclose($listener);

// Replay the runner's INI flags, including its exact extension path. Do not
// append extension=swoole.so: it may be a different build or load Swoole twice.
$command = (PHP_OS_FAMILY === 'Windows' ? '' : 'exec ')
    . escapeshellarg(get_php_cgi_executable()) . ' ' . getenv('TEST_PHP_EXTRA_ARGS')
    . ' -d cgi.force_redirect=0 -b ' . escapeshellarg($address);
$environment = array_merge(getenv(), ['PHP_FCGI_CHILDREN' => '0', 'PHP_FCGI_MAX_REQUESTS' => '2']);
$stdoutFile = tempnam(sys_get_temp_dir(), 'sw-fcgi-out-');
$stderrFile = tempnam(sys_get_temp_dir(), 'sw-fcgi-err-');
$process = null;

try {
    // Files cannot fill a pipe and deadlock the child, and remain readable after proc_close().
    $process = proc_open($command, [
        0 => ['pipe', 'r'],
        1 => ['file', $stdoutFile, 'w'],
        2 => ['file', $stderrFile, 'w'],
    ], $pipes, null, $environment, ['bypass_shell' => true]);
    if (!is_resource($process)) {
        throw new RuntimeException('cannot start php-cgi');
    }
    fclose($pipes[0]);
    $params = [
        'SCRIPT_FILENAME' => __DIR__ . '/name_resolver_cluster_request_lifetime.inc',
        'SCRIPT_NAME' => '/fixture',
        'REQUEST_METHOD' => 'GET',
        'SERVER_PROTOCOL' => 'HTTP/1.1',
    ];
    $pids = [];
    foreach (['first', 'second'] as $phase) {
        [$stdout, $stderr, $status] = fastcgi_test_request($address, $params + ['QUERY_STRING' => $phase]);
        Assert::same($status, 0);
        Assert::same($stderr, '');
        // FastCGI STDOUT includes HTTP response headers, even with php-cgi -q.
        $separator = strpos($stdout, "\r\n\r\n");
        Assert::notSame($separator, false);
        $response = json_decode(substr($stdout, $separator + 4), true, 512, JSON_THROW_ON_ERROR);
        Assert::same($response['resolved'], '127.0.0.2');
        $pids[] = $response['pid'];
    }
    Assert::same($pids[0], $pids[1], 'both requests must use the same interpreter process');

    $deadline = microtime(true) + 5;
    do {
        $status = proc_get_status($process);
        if (!$status['running']) {
            break;
        }
        usleep(10000);
    } while (microtime(true) < $deadline);
    if ($status['running']) {
        throw new RuntimeException('php-cgi did not exit after two requests');
    }
    Assert::false($status['signaled']);
    Assert::same($status['exitcode'], 0);
    proc_close($process);
    $process = null;
    Assert::same(file_get_contents($stdoutFile), '');
    Assert::same(file_get_contents($stderrFile), '');
    echo "DONE\n";
} catch (Throwable $error) {
    throw new RuntimeException($error->getMessage()
        . "\nphp-cgi response:\n" . ($stdout ?? '')
        . "\nphp-cgi diagnostics:\n" . file_get_contents($stdoutFile) . file_get_contents($stderrFile), 0, $error);
} finally {
    if (is_resource($process)) {
        $status = proc_get_status($process);
        if ($status['running']) {
            proc_terminate($process, 9);
        }
        proc_close($process);
    }
    unlink($stdoutFile);
    unlink($stderrFile);
}
?>
--EXPECT--
DONE
