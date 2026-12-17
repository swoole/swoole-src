--TEST--
swoole_http_server: zero-argument HTTP and WebSocket methods validate before checking context
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use function SwooleTest\rejectExtraArguments;

rejectExtraArguments(new Swoole\Http\Cookie(), ['toString', 'toArray', 'reset']);
rejectExtraArguments(new Swoole\Http\Request(), ['getContent', 'getData', 'getMethod', 'isCompleted']);
rejectExtraArguments(new Swoole\Http\Response(), ['initHeader', 'isWritable', 'upgrade', 'close', 'detach']);
rejectExtraArguments(new Swoole\WebSocket\Frame(), ['__toString']);
rejectExtraArguments(new Swoole\Coroutine\Http\Server('127.0.0.1', 0), ['start', 'shutdown']);

echo "DONE\n";
?>
--EXPECT--
DONE
