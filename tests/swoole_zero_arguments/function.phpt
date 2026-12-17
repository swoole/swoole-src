--TEST--
swoole_function: zero-argument functions and static methods reject extra arguments
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use SwooleTest\Assert;
use function SwooleTest\assertRejectsExtraArgument;
use function SwooleTest\rejectExtraArguments;

$functions = [
    'swoole_version',
    'swoole_clear_error',
    'swoole_last_error',
    'swoole_cpu_num',
    'swoole_mime_type_list',
    'swoole_errno',
    'swoole_get_local_mac',
    'swoole_internal_call_user_shutdown_begin',
    'swoole_clear_dns_cache',
];
if (PHP_OS_FAMILY !== 'Windows') {
    $functions[] = 'swoole_get_vm_status';
    $functions[] = 'swoole_get_objects';
}
foreach ($functions as $function) {
    assertRejectsExtraArgument($function, $function);
}

rejectExtraArguments(Swoole\Timer::class, ['stats', 'list', 'clearAll']);
rejectExtraArguments(Swoole\Runtime::class, ['getHookFlags']);
rejectExtraArguments(Swoole\Coroutine::class, [
    'stats', 'getCid', 'yield', 'isCanceled', 'list', 'enableScheduler', 'disableScheduler', 'getOptions',
]);
if (method_exists(Swoole\Coroutine::class, 'getExecuteTime')) {
    rejectExtraArguments(Swoole\Coroutine::class, ['getExecuteTime']);
}
rejectExtraArguments(new Swoole\ExitException(), ['getFlags', 'getStatus']);
rejectExtraArguments(new Swoole\Coroutine\CanceledException(), ['getReason']);
rejectExtraArguments(new Swoole\Coroutine\Scheduler(), ['getOptions', 'start']);
rejectExtraArguments(new Swoole\Coroutine\Lock(), ['unlock']);
$channel = new Swoole\Coroutine\Channel(1);
rejectExtraArguments($channel, ['close', 'length', 'isEmpty', 'isFull', 'stats']);

Assert::same(swoole_version(), SWOOLE_VERSION);
Assert::integer(Swoole\Coroutine::getCid());
Assert::isArray(Swoole\Timer::stats());
Assert::true($channel->close());

echo "DONE\n";
?>
--EXPECT--
DONE
