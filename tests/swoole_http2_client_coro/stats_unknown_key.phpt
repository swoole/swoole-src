--TEST--
swoole_http2_client_coro: stats returns null for an unknown key
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_no_http2();
?>
--FILE--
<?php
$client = new Swoole\Coroutine\Http2\Client('127.0.0.1');
echo (new ReflectionMethod($client, 'stats'))->getReturnType(), "\n";
var_dump($client->stats('unknown'));
var_dump(is_int($client->stats('active_stream_num')));
var_dump(is_array($client->stats()));
?>
--EXPECT--
array|int|null
NULL
bool(true)
bool(true)
