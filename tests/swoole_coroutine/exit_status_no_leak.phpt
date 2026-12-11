--TEST--
swoole_coroutine: ExitException owns exit status without leaking references
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
function statusRefcount(mixed &$value): int
{
    ob_start();
    debug_zval_dump($value);
    $dump = ob_get_clean();
    if (!preg_match('/refcount\((\d+)\)/', $dump, $matches)) {
        throw new RuntimeException('Expected a refcounted status');
    }
    return (int) $matches[1];
}

function verifyExitStatus(mixed $status): void
{
    try {
        exit($status);
    } catch (Swoole\ExitException $exception) {
        if ($exception->getStatus() !== $status
            || $exception->getFlags() !== SWOOLE_EXIT_IN_COROUTINE) {
            throw new RuntimeException('ExitException lost the status or flags');
        }
        return;
    }
    throw new RuntimeException('exit() did not throw');
}

Swoole\Coroutine\run(function () {
    $string = str_repeat('exit-', 64) . getmypid();
    $before = statusRefcount($string);
    for ($i = 0; $i < 100; $i++) {
        verifyExitStatus($string);
    }
    if (statusRefcount($string) !== $before) {
        throw new RuntimeException('String status leaked references');
    }
    verifyExitStatus(0);
    verifyExitStatus(7);
    verifyExitStatus(str_repeat('temporary-', 32));
    try {
        exit('literal-status');
    } catch (Swoole\ExitException $exception) {
        if ($exception->getStatus() !== 'literal-status') {
            throw new RuntimeException('Literal status was lost');
        }
        unset($exception);
    }
    $temporary = str_repeat('temporary-', 32) . getmypid();
    try {
        exit(str_repeat('temporary-', 32) . getmypid());
    } catch (Swoole\ExitException $exception) {
        if ($exception->getStatus() !== $temporary) {
            throw new RuntimeException('Temporary status was lost');
        }
        unset($exception);
    }
    $reference =& $string;
    try {
        exit($reference);
    } catch (Swoole\ExitException $exception) {
        if ($exception->getStatus() !== $string) {
            throw new RuntimeException('Referenced status was lost');
        }
        unset($exception);
    }
    try {
        exit;
    } catch (Swoole\ExitException $exception) {
        if ($exception->getStatus() !== (PHP_VERSION_ID < 80400 ? null : 0)) {
            throw new RuntimeException('Incorrect status for exit without an operand');
        }
        unset($exception);
    }

    if (PHP_VERSION_ID >= 80400) {
        return;
    }
    foreach ([null, true, false, 1.25] as $scalar) {
        verifyExitStatus($scalar);
    }

    $payload = str_repeat('array-', 64) . getmypid();
    $array = ['detail' => $payload];
    $before = statusRefcount($payload);
    for ($i = 0; $i < 100; $i++) {
        verifyExitStatus($array);
    }
    if (statusRefcount($payload) !== $before) {
        throw new RuntimeException('Array status leaked its contents');
    }
    try {
        exit($array);
    } catch (Swoole\ExitException $exception) {
        $array['changed'] = true;
        if (isset($exception->getStatus()['changed'])) {
            throw new RuntimeException('Exit status did not preserve array copy-on-write');
        }
        unset($exception);
    }

    foreach ([false, true] as $inArray) {
        $object = new stdClass;
        $weak = WeakReference::create($object);
        $status = $inArray ? ['object' => $object] : $object;
        verifyExitStatus($status);
        unset($status, $object);
        if ($weak->get() !== null) {
            throw new RuntimeException('Exit status kept an object alive');
        }
    }

    $resource = fopen('php://memory', 'r+');
    $id = get_resource_id($resource);
    verifyExitStatus($resource);
    unset($resource);
    if (isset(get_resources()[$id])) {
        throw new RuntimeException('Exit status kept a resource alive');
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
