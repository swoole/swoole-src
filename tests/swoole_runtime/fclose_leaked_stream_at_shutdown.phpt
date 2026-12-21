--TEST--
swoole_runtime: a stream with a stranded reader is released at shutdown without an event loop
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_ALL);

Swoole\Coroutine\run(function () {
    $server = stream_socket_server('tcp://127.0.0.1:0');
    $name = stream_socket_get_name($server, false);
    go(function () use ($server) {
        stream_socket_accept($server, 5);
        Co::sleep(1);
    });
    $stream = stream_socket_client("tcp://$name");
    go(function () use ($stream) {
        fread($stream, 10);
    });
    go(function () use ($stream) {
        fclose($stream);
        fclose($stream);
    });
    Co::sleep(0.1);
});
?>
--EXPECTF--

Fatal error: Uncaught TypeError: fclose(): supplied resource is not a valid stream resource in %s:%d
Stack trace:
%A
