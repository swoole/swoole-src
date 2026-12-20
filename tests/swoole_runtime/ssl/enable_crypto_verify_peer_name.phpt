--TEST--
swoole_runtime/ssl: verify the original peer name when upgrading TCP to TLS
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_no_ssl();
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

Swoole\Runtime::enableCoroutine();
swoole_async_set(['log_level' => SWOOLE_LOG_NONE]);

// The certificate is issued to 127.0.0.1. The same server is reachable as localhost.
$cases = [
    'matching host' => ['tcp://127.0.0.1', []],
    'other host' => ['tcp://localhost', []],
    'other host without scheme' => ['localhost', []],
    'other host, matching peer_name' => ['tcp://localhost', ['peer_name' => '127.0.0.1']],
    'other host, verify_peer_name off' => ['tcp://localhost', ['verify_peer_name' => false]],
    'matching host, wrong peer_name' => ['tcp://127.0.0.1', ['peer_name' => 'other.example']],
    'persistent matching host' => ['tcp://127.0.0.1', [], STREAM_CLIENT_PERSISTENT],
];

$ready = new Chan;

go(function () use ($ready, $cases) {
    $context = stream_context_create(['ssl' => [
        'local_cert' => SSL_FILE_DIR . '/server.crt',
        'local_pk' => SSL_FILE_DIR . '/server.key',
    ]]);
    $socket = stream_socket_server("ssl://127.0.0.1:0", $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context);
    $ready->push((int) substr(strrchr(stream_socket_get_name($socket, false), ':'), 1));
    foreach ($cases as $_) {
        $conn = @stream_socket_accept($socket, 2);
        if ($conn) {
            fclose($conn);
        }
    }
});

go(function () use ($ready, $cases) {
    $port = $ready->pop();
    foreach ($cases as $name => $case) {
        [$address, $options] = $case;
        $flags = STREAM_CLIENT_CONNECT | ($case[2] ?? 0);
        $context = stream_context_create(['ssl' => ['cafile' => SSL_FILE_DIR . '/ca.crt'] + $options]);
        $fp = stream_socket_client("{$address}:{$port}", $errno, $errstr, 3, $flags, $context);
        Assert::assert(is_resource($fp));
        $ok = @stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
        echo $name, ': ', $ok ? 'accepted' : 'refused', "\n";
        fclose($fp);
    }
});
?>
--EXPECT--
matching host: accepted
other host: refused
other host without scheme: refused
other host, matching peer_name: accepted
other host, verify_peer_name off: accepted
matching host, wrong peer_name: refused
persistent matching host: accepted
