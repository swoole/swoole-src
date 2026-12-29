--TEST--
swoole_client_sync: sendto and shutdown validate PHP integers before narrowing
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Client;

$udp = stream_socket_server('udp://127.0.0.1:0', $errno, $errstr, STREAM_SERVER_BIND);
$port = (int) substr(strrchr(stream_socket_get_name($udp, false), ':'), 1);
$client = new Client(SWOOLE_SOCK_UDP);
if (PHP_INT_SIZE === 8) {
    Assert::false($client->sendto('127.0.0.1', (1 << 32) + $port, 'invalid'));
    Assert::same($client->errCode, SWOOLE_ERROR_BAD_PORT);
}
Assert::true($client->sendto('127.0.0.1', $port, 'valid'));
stream_set_timeout($udp, 2);
Assert::same(stream_socket_recvfrom($udp, 16), 'valid');
$client->close();
fclose($udp);

$tcp = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) substr(strrchr(stream_socket_get_name($tcp, false), ':'), 1);
$client = new Client(SWOOLE_SOCK_TCP);
Assert::true($client->connect('127.0.0.1', $port));
$peer = stream_socket_accept($tcp, 2);
if (PHP_INT_SIZE === 8) {
    Assert::false($client->shutdown((1 << 32) + Client::SHUT_WR));
}
Assert::true($client->shutdown(Client::SHUT_WR));
stream_set_timeout($peer, 2);
Assert::same(fread($peer, 1), '');
Assert::true(feof($peer));
fclose($peer);
$client->close();
fclose($tcp);
echo "DONE\n";
?>
--EXPECT--
DONE
