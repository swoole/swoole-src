--TEST--
swoole_client: select accepts an explicit null timeout in strict mode
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
declare(strict_types=1);

[$reader, $writer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
$read = [$reader];
$write = $except = null;
var_dump(swoole_client_select($read, $write, $except, timeout: null), count($read));

fwrite($writer, 'x');
$read = [$reader];
var_dump(swoole_select($read, $write, $except, null), count($read));
?>
--EXPECT--
int(0)
int(0)
int(1)
int(1)
