--TEST--
swoole_coroutine: missing and null options are ignored while false and zero remain valid
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
function assertNativeHookFlags(int $expected): void
{
    // Observe the native configuration directly; Coroutine\run() also derives
    // defaults from the separately stored PHP options array.
    $scheduler = new Swoole\Coroutine\Scheduler;
    $scheduler->add(function () use ($expected) {
        $actual = Swoole\Runtime::getHookFlags();
        if ($actual !== $expected) {
            throw new RuntimeException("Expected hook flags $expected, got $actual");
        }
    });
    if (!$scheduler->start()) {
        throw new RuntimeException('Scheduler failed to start');
    }
}

Swoole\Coroutine::set(['hook_flags' => SWOOLE_HOOK_TCP]);
foreach ([[], ['hook_flags' => null]] as $options) {
    Swoole\Coroutine::set($options);
    assertNativeHookFlags(SWOOLE_HOOK_TCP);
}
$value = null;
Swoole\Coroutine::set(['hook_flags' => &$value]);
assertNativeHookFlags(SWOOLE_HOOK_TCP);
foreach ([false, 0] as $flags) {
    Swoole\Coroutine::set(['hook_flags' => $flags]);
    assertNativeHookFlags(0);
}
echo "DONE\n";
?>
--EXPECT--
DONE
