--TEST--
swoole_client: destructor calls the runtime class close method
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
$listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
if (!$listener) {
    throw new RuntimeException($error, $errno);
}
$address = stream_socket_get_name($listener, false);
$port = (int) substr($address, strrpos($address, ':') + 1);

$client = new class(SWOOLE_SOCK_TCP) extends Swoole\Client {
    public function close(bool $force = false): bool
    {
        echo "CLOSE\n";
        return parent::close($force);
    }
};
if (!$client->connect('127.0.0.1', $port)) {
    throw new RuntimeException('connect failed');
}
unset($client);
fclose($listener);
echo "DONE\n";
?>
--EXPECT--
CLOSE
DONE
