--TEST--
swoole_runtime: Github#5104 https://github.com/swoole/swoole-src/issues/5104
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use function Co\run;

run(function () {
    $socket1 = stream_socket_server('tcp://127.0.0.1:0');
    Assert::assert(is_resource($socket1));
    $address = stream_socket_get_name($socket1, false);
    $socket2 = stream_socket_client('tcp://' . $address);
    Assert::assert(is_resource($socket2));

    stream_set_blocking($socket1, 0);
    stream_set_blocking($socket2, 0);

    $read = [$socket1, $socket2];
    $write = [$socket2];
    $except = null;
    $timeout = null;
    Assert::greaterThan(stream_select($read, $write, $except, $timeout, null), 0);

    if (in_array($socket1, $read)) {
        $client = stream_socket_accept($socket1);
        fwrite($client, "Hello world!\n");
    }
    if (in_array($socket2, $read)) {
        $response = fread($socket2, 1024);
    }
    if (in_array($socket2, $write)) {
        fwrite($socket2, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    }
    if (isset($client)) {
        fclose($client);
    }
    fclose($socket2);
    fclose($socket1);
    echo 'DONE';
});
?>
--EXPECT--
DONE
