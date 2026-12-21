--TEST--
swoole_runtime/stream_select: rw events
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Atomic;
use Swoole\Runtime;

Runtime::enableCoroutine();

$n = new Atomic(1);
$ready = new Swoole\Coroutine\Channel(2);
$listening = new Swoole\Coroutine\Channel(1);

go(function () use ($n, $listening, $ready) {
    $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN);
    Assert::resource($server);
    $listening->push(stream_socket_get_name($server, false));
    while ($n->get()) {
        $conn = @stream_socket_accept($server, 0.1);
        if ($conn) {
            go(function () use ($conn, $ready) {
                fwrite($conn, 'The local time is ' . date('n/j/Y g:i a'));
                $ready->push(true);
                echo fread($conn, 8192);
                fclose($conn);
            });
        }
    }
    fclose($server);
});

go(function () use ($n, $ready, $listening) {
    $address = $listening->pop(5);
    $fp1 = stream_socket_client("tcp://$address", $errno, $errstr, 30);
    $fp2 = stream_socket_client("tcp://$address", $errno, $errstr, 30);
    $r_array = [$fp1, $fp2];
    $w_array = [$fp1, $fp2];
    $e_array = null;
    Assert::true($ready->pop(5));
    Assert::true($ready->pop(5));
    $retval = stream_select($r_array, $w_array, $e_array, 10);
    Assert::same($retval, 4);
    Assert::same(count($r_array), 2);
    Assert::same(count($w_array), 2);
    $n->set(0);
    fclose($fp1);
    fclose($fp2);
});
?>
--EXPECT--
