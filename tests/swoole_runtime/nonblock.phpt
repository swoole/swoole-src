--TEST--
swoole_runtime: nonblock
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Co\run(function () {
    $server = stream_socket_server('tcp://127.0.0.1:0', $errorCode, $errorMessage);
    Assert::resource($server);
    $address = stream_socket_get_name($server, false);
    $socket = stream_socket_client(
        "tcp://$address",
        $errorCode,
        $errorMessage,
        1,
        STREAM_CLIENT_CONNECT
    );
    Assert::resource($socket);
    $peer = stream_socket_accept($server);
    Assert::resource($peer);
    stream_set_timeout($socket, 5);
    stream_set_blocking($socket, false);
    $receivedData = fread($socket, 1);
    Assert::assert($receivedData === '');
    fclose($socket);
    fclose($peer);
    fclose($server);
});
?>
--EXPECT--
