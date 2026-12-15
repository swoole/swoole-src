--TEST--
swoole_runtime/ssl: a hooked tcp:// stream upgraded to TLS verifies the peer name like ext/openssl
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

$ready = new Chan;

go(function () use ($ready) {
    $context = stream_context_create(['ssl' => [
        'local_cert' => SSL_FILE_DIR . '/server.crt',
        'local_pk' => SSL_FILE_DIR . '/server.key',
    ]]);
    $socket = stream_socket_server("ssl://127.0.0.1:0", $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context);
    $ready->push((int) substr(strrchr(stream_socket_get_name($socket, false), ':'), 1));
    for ($i = 0; $i < 5; $i++) {
        $conn = @stream_socket_accept($socket, 2);
        if ($conn) {
            fclose($conn);
        }
    }
});

go(function () use ($ready) {
    $port = $ready->pop();
    $cafile = SSL_FILE_DIR . '/ca.crt';
    // The certificate is issued to 127.0.0.1; "localhost" reaches the same server under another name.
    $cases = [
        'matching host' => ['127.0.0.1', ['cafile' => $cafile]],
        'other host' => ['localhost', ['cafile' => $cafile]],
        'other host, matching peer_name' => ['localhost', ['cafile' => $cafile, 'peer_name' => '127.0.0.1']],
        'other host, verify_peer_name off' => ['localhost', ['cafile' => $cafile, 'verify_peer_name' => false]],
        'matching host, wrong peer_name' => ['127.0.0.1', ['cafile' => $cafile, 'peer_name' => 'other.example']],
    ];
    foreach ($cases as $name => [$host, $options]) {
        $fp = stream_socket_client("tcp://{$host}:{$port}", $errno, $errstr, 3, STREAM_CLIENT_CONNECT, stream_context_create(['ssl' => $options]));
        $ok = $fp && @stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
        echo $name, ': ', $ok ? 'accepted' : 'refused', "\n";
        if ($fp) {
            fclose($fp);
        }
    }
});
?>
--EXPECT--
matching host: accepted
other host: refused
other host, matching peer_name: accepted
other host, verify_peer_name off: accepted
matching host, wrong peer_name: refused
