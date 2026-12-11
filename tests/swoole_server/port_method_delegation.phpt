--TEST--
swoole_server: port method delegation preserves settings and callback ownership
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
$server = new Swoole\Server('127.0.0.1', 0, SWOOLE_BASE);
var_dump($server->set(['open_eof_check' => true, 'package_eof' => "\r\n"]));
var_dump($server->getCallback('receive'));
$callback = function () {};
var_dump($server->on('receive', $callback));
$returned = $server->getCallback('Receive');
var_dump($returned === $callback);
unset($server, $callback);
var_dump($returned instanceof Closure);
?>
--EXPECT--
bool(true)
NULL
bool(true)
bool(true)
bool(true)
