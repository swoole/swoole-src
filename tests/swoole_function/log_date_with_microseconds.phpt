--TEST--
swoole_function: a full-length log date leaves room for six microsecond digits
--FILE--
<?php
swoole_async_set(['log_date_format' => str_repeat('X', 127)]);
swoole_error_log(SWOOLE_LOG_NOTICE, 'plain');
swoole_async_set(['log_date_with_microseconds' => true]);
swoole_error_log(SWOOLE_LOG_NOTICE, 'fraction');
?>
--EXPECTREGEX--
\[X{127} \S+\]\tNOTICE\tplain
\[X{127}<\.\d{6}> \S+\]\tNOTICE\tfraction
