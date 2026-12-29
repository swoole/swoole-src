--TEST--
swoole_server: stats returns false before start
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
$server = new Swoole\Server('127.0.0.1', 0);
var_dump($server->stats());
echo (new ReflectionMethod($server, 'stats'))->getReturnType(), "\n";
?>
--EXPECTF--
Warning: Swoole\Server::stats(): server is not running in %s on line %d
bool(false)
array|false
