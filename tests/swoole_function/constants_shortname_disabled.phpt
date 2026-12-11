--TEST--
swoole_function: disabled short names retain a boolean false constant
--INI--
swoole.use_shortname=Off
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
var_dump(SWOOLE_USE_SHORTNAME);
var_dump((new ReflectionExtension('swoole'))->getConstants()['SWOOLE_USE_SHORTNAME']);
?>
--EXPECT--
bool(false)
bool(false)
