--TEST--
swoole_runtime/file_hook: preserve PHP 8.6 stream exceptions and error codes
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
if (PHP_VERSION_ID < 80600) {
    exit('skip requires PHP 8.6 stream errors');
}
?>
--FILE--
<?php
Swoole\Runtime::setHookFlags(SWOOLE_HOOK_FILE);
Swoole\Coroutine\run(function () {
    $context = stream_context_create(['stream' => ['error_mode' => StreamErrorMode::Exception]]);
    try {
        unlink(__FILE__ . '/missing', $context);
    } catch (StreamException $exception) {
        echo $exception->getErrors()[0]->code->name, "\n";
    }
});
?>
--EXPECT--
UnlinkFailed
