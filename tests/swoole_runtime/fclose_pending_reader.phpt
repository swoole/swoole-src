--TEST--
swoole_runtime: fclose waits for a pending reader and later closers get an invalid resource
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
    $order = [];
    go(function () use ($stream, &$order) {
        $order[] = 'read:' . var_export(fread($stream, 10), true);
    });
    go(function () use ($stream, &$order) {
        $order[] = 'close:' . var_export(fclose($stream), true);
    });
    Co::sleep(0.1);
    try {
        fclose($stream);
    } catch (Throwable $e) {
        $order[] = 'invalid';
    }
    Co::sleep(0.1);
    echo implode(',', $order), "\n";
});
echo "DONE\n";
?>
--EXPECT--
read:'',close:true,invalid
DONE
