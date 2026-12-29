--TEST--
swoole_process: exit returns false outside the child process
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_class_not_exist(Swoole\Process::class);
?>
--FILE--
<?php
$process = new Swoole\Process(static function () {}, false, 0);
var_dump($process->exit());
echo (new ReflectionMethod($process, 'exit'))->getReturnType(), "\n";
?>
--EXPECTF--
Warning: Swoole\Process::exit(): not current process in %s on line %d
bool(false)
false
