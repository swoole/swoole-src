--TEST--
swoole_client_sync: sendfile keeps high offset bits when validating the file range
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip('64-bit integers are required', PHP_INT_SIZE < 8);
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Swoole\Coroutine::set(['log_level' => SWOOLE_LOG_ERROR]);
$listener = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) substr(strrchr(stream_socket_get_name($listener, false), ':'), 1);
$client = new Swoole\Client(SWOOLE_SOCK_TCP);
Assert::true($client->connect('127.0.0.1', $port));
$peer = stream_socket_accept($listener, 2);
stream_set_timeout($peer, 2);

$file = tempnam(sys_get_temp_dir(), 'swoole-offset-');
try {
    file_put_contents($file, '0123456789');
    Assert::false(@$client->sendfile($file, (1 << 32) + 1, 3));
    Assert::true($client->sendfile($file, 4, 3));
    Assert::same(stream_get_contents($peer, 3), '456');
} finally {
    $client->close();
    fclose($peer);
    fclose($listener);
    unlink($file);
}
echo "DONE\n";
?>
--EXPECT--
DONE
