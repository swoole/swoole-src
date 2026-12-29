--TEST--
swoole_client: specifying only the recv flag uses the native default buffer size
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
$listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
$port = (int) parse_url(stream_socket_get_name($listener, false), PHP_URL_PORT);
$client = new Swoole\Client(SWOOLE_SOCK_TCP);
$client->connect('127.0.0.1', $port, 2);
$peer = stream_socket_accept($listener, 2);

// The last byte belongs to the next read even when MSG_WAITALL is set.
$data = str_repeat('a', 65535) . 'b';
while ($data !== '') {
    $written = fwrite($peer, $data);
    if (!$written) {
        throw new RuntimeException('Failed to write test data');
    }
    $data = substr($data, $written);
}
fclose($peer);

var_dump(strlen($client->recv(flag: Swoole\Client::MSG_WAITALL)));
var_dump($client->recv(1));
$client->close();
fclose($listener);
?>
--EXPECT--
int(65535)
string(1) "b"
