--TEST--
swoole_process_pool: set and constructor enforce the same coroutine IPC restrictions
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Process\Pool;

Assert::setThrowException(true);
$message = 'the parameter $ipc_type must be SWOOLE_IPC_UNIXSOCK when enable coroutine';
foreach ([SWOOLE_IPC_SOCKET, SWOOLE_IPC_MSGQUEUE] as $ipc) {
    try {
        new Pool(1, $ipc, 0, true);
        Assert::true(false, 'Constructor must reject this coroutine IPC mode');
    } catch (Error $error) {
        Assert::same($error->getMessage(), $message);
        unset($error);
    }

    // No invalid pool is started. A private message queue is released with this object.
    $pool = new Pool(1, $ipc);
    $callback = static fn() => true;
    $reference = WeakReference::create($callback);
    try {
        $pool->set(['enable_coroutine' => true, 'exit_condition' => $callback]);
        Assert::true(false, 'set() must reject the same coroutine IPC mode');
    } catch (Error $error) {
        Assert::same($error->getMessage(), $message);
        // Exception traces hold argument arrays and their callback references.
        unset($error);
    }
    unset($callback);
    Assert::null($reference->get(), 'Failed validation must not register global coroutine options');
    Assert::null($pool->set(['enable_coroutine' => false]));
    unset($pool);
}

foreach ([SWOOLE_IPC_NONE, SWOOLE_IPC_UNIXSOCK] as $ipc) {
    $pool = new Pool(1, $ipc, 0, true);
    foreach ([false, true, false] as $enabled) {
        Assert::null($pool->set(['enable_coroutine' => $enabled]));
    }
    unset($pool);
}
echo "DONE\n";
?>
--EXPECT--
DONE
