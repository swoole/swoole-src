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
    $server   = stream_socket_server('tcp://127.0.0.1:0');
    $name     = stream_socket_get_name($server, false);
    $accepted = new Swoole\Coroutine\Channel(1);
    $release  = new Swoole\Coroutine\Channel(1);
    go(function () use ($server, $accepted, $release) {
        // Keep the peer alive: this test must cancel a pending read, not race a remote EOF.
        $peer = stream_socket_accept($server, 5);
        Assert::true(is_resource($peer));
        $accepted->push(true);
        $release->pop();
        fclose($peer);
        fclose($server);
    });
    $stream = stream_socket_client("tcp://{$name}");
    $accepted->pop();
    $order = [];
    go(function () use ($stream, &$order) {
        $order[] = 'read:' . var_export(fread($stream, 10), true);
    });
    $closed = new Swoole\Coroutine\Channel(1);
    go(function () use ($stream, &$order, $closed) {
        $order[] = 'close:' . var_export(fclose($stream), true);
        $closed->push(true);
    });
    $closed->pop();
    try {
        fclose($stream);
    } catch (TypeError $e) {
        $order[] = 'invalid';
    }
    $release->push(true);
    echo implode(',', $order), "\n";
});
echo "DONE\n";
?>
--EXPECT--
read:false,close:true,invalid
DONE
