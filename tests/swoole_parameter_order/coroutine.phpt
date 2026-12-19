--TEST--
swoole: check parameters before looking up the current coroutine or scheduler
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use Swoole\Coroutine;
use Swoole\Runtime;

rejectTypes(Coroutine::class, ['join'], [false]);
rejectTypes(Coroutine\System::class, ['gethostbyname', 'dnsLookup']);
rejectTypes(Coroutine\System::class, ['dnsLookup'], ['localhost', []]);
if (PHP_OS_FAMILY !== 'Windows') {
    rejectTypes(Coroutine\System::class, ['wait', 'waitPid']);
    rejectTypes(Coroutine\System::class, ['waitSignal'], [1, []]);
}
expectParameterError('swoole_test_kernel_coroutine', [[]]);
$channel = new Coroutine\Channel(1);
rejectTypes($channel, ['push'], ['data', []]);
rejectTypes($channel, ['pop']);
$scheduler = new Coroutine\Scheduler();
rejectTypes($scheduler, ['add'], [false]);
rejectTypes($scheduler, ['parallel'], [1, false]);
rejectTypes(Runtime::class, ['enableCoroutine', 'setHookFlags']);

Runtime::enableCoroutine(SWOOLE_HOOK_STREAM_FUNCTION);
try {
    expectParameterError('stream_select', [[], [], [], []]);
    if (PHP_VERSION_ID >= 80400) {
        expectParameterError('exit', [[]]);
    }
} finally {
    Runtime::enableCoroutine(0);
}

echo "DONE\n";
?>
--EXPECT--
DONE
