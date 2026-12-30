--TEST--
swoole_runtime: module dependencies provide the php stream wrapper and SPL parent classes at startup
--INI--
swoole.enable_library=0
--FILE--
<?php
$deps = (new ReflectionExtension('swoole'))->getDependencies();
var_dump($deps['standard'], $deps['spl']);
var_dump(get_parent_class(Swoole\Coroutine\Context::class));
var_dump(get_parent_class(Swoole\Timer\Iterator::class));

$stream = fopen('php://memory', 'w+');
fwrite($stream, 'swoole');
rewind($stream);
var_dump(stream_get_contents($stream));
fclose($stream);
?>
--EXPECT--
string(8) "Required"
string(8) "Required"
string(11) "ArrayObject"
string(13) "ArrayIterator"
string(6) "swoole"
