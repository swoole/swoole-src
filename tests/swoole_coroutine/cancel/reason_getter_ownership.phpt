--TEST--
swoole_coroutine: CanceledException getReason returns an owned value
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
$exception = new Swoole\Coroutine\CanceledException;
if ($exception->getReason() !== null) {
    throw new RuntimeException('Incorrect default cancellation reason');
}
$reason = (object) ['detail' => str_repeat('reason-', 32)];
$weak = WeakReference::create($reason);
$property = new ReflectionProperty(Swoole\Coroutine\CanceledException::class, 'reason');
$property->setValue($exception, $reason);
$returned = $exception->getReason();
if ($returned !== $reason) {
    throw new RuntimeException('Getter lost the cancellation reason');
}
unset($reason, $exception);
if ($weak->get() !== $returned || $returned->detail !== str_repeat('reason-', 32)) {
    throw new RuntimeException('Returned reason did not outlive the exception');
}
unset($returned);
if ($weak->get() !== null) {
    throw new RuntimeException('Getter leaked the cancellation reason');
}
echo "DONE\n";
?>
--EXPECT--
DONE
