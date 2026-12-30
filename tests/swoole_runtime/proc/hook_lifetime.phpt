--TEST--
swoole_runtime/proc: keep live process handles usable across hook switches
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_win();
skip_if_function_not_exist('proc_open');
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\System;
use Swoole\Runtime;

function wait_for_exit_status($process, float $timeout = 5.0): array
{
    $deadline = microtime(true) + $timeout;
    do {
        $status = proc_get_status($process);
        if (!$status['running']) {
            return $status;
        }
        usleep(10000);
    } while (microtime(true) < $deadline);

    throw new RuntimeException('Process did not exit before deadline');
}

function start_ready_child(string $body, array &$pipes): mixed
{
    $code = 'echo "ready\n"; flush(); ' . $body;
    $process = proc_open(
        [PHP_BINARY, '-n', '-r', $code],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w']],
        $pipes
    );
    Assert::true(is_resource($process));
    Assert::same(fgets($pipes[1]), "ready\n");
    return $process;
}

// 1. Coroutine process opened inside Co\run(), still running when closed directly after Co\run() disables hooks.
$runningAfterLoop = null;
$runningPipes = [];
Coroutine\run(static function () use (&$runningAfterLoop, &$runningPipes): void {
    $runningAfterLoop = start_ready_child('fgets(STDIN); exit(7);', $runningPipes);
    Assert::same(get_resource_type($runningAfterLoop), 'process/coroutine');
});
$status = proc_get_status($runningAfterLoop);
$expectedKeys = PHP_VERSION_ID >= 80300
    ? ['command', 'pid', 'cached', 'running', 'signaled', 'stopped', 'exitcode', 'termsig', 'stopsig']
    : ['command', 'pid', 'running', 'signaled', 'stopped', 'exitcode', 'termsig', 'stopsig'];
Assert::same(array_keys($status), $expectedKeys);
Assert::true($status['running']);
if (PHP_VERSION_ID >= 80300) {
    Assert::false($status['cached']);
}
// Leaving stdin open until proc_close() keeps the child alive into the non-coroutine waitpid path;
// proc_co_rsrc_dtor() closes the pipe first, unblocking fgets(STDIN) so the child exits 7.
Assert::same(proc_close($runningAfterLoop), 7);

// 2. Coroutine process normal nonzero exit polled twice and closed after Co\run().
$exitedAfterLoop = null;
$exitedPipes = [];
Coroutine\run(static function () use (&$exitedAfterLoop, &$exitedPipes): void {
    $exitedAfterLoop = start_ready_child('fgets(STDIN); exit(7);', $exitedPipes);
});
fwrite($exitedPipes[0], "go\n");
fclose($exitedPipes[0]);
fclose($exitedPipes[1]);
$first = wait_for_exit_status($exitedAfterLoop);
Assert::false($first['running']);
Assert::false($first['signaled']);
Assert::same($first['exitcode'], 7);
$second = proc_get_status($exitedAfterLoop);
if (PHP_VERSION_ID >= 80300) {
    Assert::true($first['cached']);
    Assert::true($second['cached']);
    Assert::same($second['exitcode'], 7);
    Assert::same(proc_close($exitedAfterLoop), 7);
} else {
    Assert::same($second['exitcode'], -1);
    Assert::same(proc_close($exitedAfterLoop), -1);
}

// 3. Coroutine process terminated with named args, polled twice, and closed after Co\run().
$signaledAfterLoop = null;
$signaledPipes = [];
Coroutine\run(static function () use (&$signaledAfterLoop, &$signaledPipes): void {
    $signaledAfterLoop = start_ready_child('sleep(5);', $signaledPipes);
});
Assert::true(proc_get_status($signaledAfterLoop)['running']);
Assert::true(proc_terminate(signal: SIGKILL, process: $signaledAfterLoop));
$sigFirst = wait_for_exit_status($signaledAfterLoop);
Assert::false($sigFirst['running']);
Assert::true($sigFirst['signaled']);
Assert::same($sigFirst['termsig'], SIGKILL);
Assert::same($sigFirst['exitcode'], -1);
$sigSecond = proc_get_status($signaledAfterLoop);
Assert::false($sigSecond['running']);
Assert::false($sigSecond['signaled']);
Assert::same($sigSecond['termsig'], 0);
Assert::same($sigSecond['exitcode'], -1);
if (PHP_VERSION_ID >= 80300) {
    Assert::false($sigFirst['cached']);
    Assert::false($sigSecond['cached']);
}
fclose($signaledPipes[0]);
fclose($signaledPipes[1]);
Assert::same(proc_close($signaledAfterLoop), -1);

// 4. Coroutine process terminated and directly closed without polling after Co\run().
$directSig = null;
$directSigPipes = [];
Coroutine\run(static function () use (&$directSig, &$directSigPipes): void {
    $directSig = start_ready_child('sleep(5);', $directSigPipes);
});
Assert::true(proc_terminate($directSig, SIGKILL));
fclose($directSigPipes[0]);
fclose($directSigPipes[1]);
Assert::same(proc_close($directSig), SIGKILL);

// 5. Explicit hook toggling via Runtime::setHookFlags() and Runtime::enableCoroutine(0).
$toggled = null;
$toggledPipes = [];
Coroutine\run(static function () use (&$toggled, &$toggledPipes): void {
    $toggled = start_ready_child('sleep(5);', $toggledPipes);
    Runtime::setHookFlags(SWOOLE_HOOK_ALL ^ SWOOLE_HOOK_PROC);
    $nativeWhileDisabled = proc_open([PHP_BINARY, '-n', '-r', 'exit(5);'], [], $nativePipes);
    Assert::same(get_resource_type($nativeWhileDisabled), 'process');
    Assert::same(proc_close($nativeWhileDisabled), 5);

    Runtime::enableCoroutine(0);
    Assert::true(proc_get_status($toggled)['running']);
    Assert::true(proc_terminate($toggled, SIGKILL));
    fclose($toggledPipes[0]);
    fclose($toggledPipes[1]);
    Assert::same(proc_close($toggled), SIGKILL);
    Runtime::enableCoroutine(SWOOLE_HOOK_ALL);
});

// 6. Native process opened before Co\run() stays usable inside Co\run(), including while a hooked
//    proc_close() installs the SIGCHLD handler and waits on a different child.
$nativeExitPipes = [];
$nativeExit = start_ready_child('fgets(STDIN); exit(7);', $nativeExitPipes);
Assert::same(get_resource_type($nativeExit), 'process');

$nativeSigPipes = [];
$nativeSig = start_ready_child('sleep(5);', $nativeSigPipes);
Assert::same(get_resource_type($nativeSig), 'process');

Coroutine\run(static function () use ($nativeExit, $nativeExitPipes, $nativeSig, $nativeSigPipes): void {
    [$gateParent, $gateChild] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
    $hooked = proc_open(
        [PHP_BINARY, '-n', '-r', 'echo "ready\n"; flush(); $f = fopen("php://fd/3", "r"); fgets($f); exit(3);'],
        [1 => ['pipe', 'w'], 3 => $gateChild],
        $hookedPipes
    );
    fclose($gateChild);
    Assert::true(is_resource($hooked));
    Assert::same(fgets($hookedPipes[1]), "ready\n");

    $closeCid = Coroutine::create(static function () use ($hooked, $hookedPipes): void {
        fclose($hookedPipes[1]);
        Assert::same(proc_close($hooked), 3);
    });

    // Release the native child while hooked proc_close() has the SIGCHLD handler active.
    fwrite($nativeExitPipes[0], "go\n");
    fclose($nativeExitPipes[0]);
    Assert::same(stream_get_contents($nativeExitPipes[1]), '');
    fclose($nativeExitPipes[1]);
    Coroutine::sleep(0.05);

    fwrite($gateParent, "go\n");
    fclose($gateParent);
    Coroutine::join([$closeCid]);

    $status = wait_for_exit_status($nativeExit);
    Assert::same($status['exitcode'], 7);
    if (PHP_VERSION_ID >= 80300) {
        Assert::true($status['cached']);
        Assert::same(proc_close($nativeExit), 7);
    } else {
        Assert::same(proc_close($nativeExit), -1);
    }

    Assert::true(proc_get_status($nativeSig)['running']);
    Assert::true(proc_terminate(signal: SIGKILL, process: $nativeSig));
    fclose($nativeSigPipes[0]);
    fclose($nativeSigPipes[1]);
    Assert::same(proc_close($nativeSig), SIGKILL);

    // Closed and non-process resources and bad args preserve native PHP exceptions.
    Assert::throws(static fn () => proc_get_status($nativeExit), TypeError::class);
    Assert::throws(static fn () => proc_terminate($nativeExit), TypeError::class);
    Assert::throws(static fn () => proc_close($nativeExit), TypeError::class);
    $stream = fopen('php://memory', 'r+');
    Assert::throws(static fn () => proc_get_status($stream), TypeError::class);
    fclose($stream);
    Assert::throws(static fn () => proc_terminate(signal: SIGTERM), ArgumentCountError::class);
});

// Closed resource checks after hooks are disabled.
Assert::throws(static fn () => proc_get_status($runningAfterLoop), TypeError::class);
Assert::throws(static fn () => proc_terminate($runningAfterLoop), TypeError::class);
Assert::throws(static fn () => proc_close($runningAfterLoop), TypeError::class);

// 7. SIGCHLD waitPid overlap: EBUSY during proc_get_status() keeps handle running, preserves the waiter,
//    and recovers after waiter cancellation.
if (!defined('SWOOLE_IOURING_DEFAULT') && !PHP_ZTS) {
    Coroutine\run(static function (): void {
        foreach (['preserve', 'cancel'] as $mode) {
            $pipes = [];
            $proc = start_ready_child('fgets(STDIN); exit(9);', $pipes);
            $pid = proc_get_status($proc)['pid'];
            $done = new Channel(1);
            $waiterCid = Coroutine::create(static function () use ($pid, $done): void {
                $done->push(['result' => System::waitPid($pid, 2.0)]);
            });

            // Waiter is now pending in waitpid_map; proc_get_status() sees EBUSY and must leave proc running.
            $busyStatus = proc_get_status($proc);
            Assert::true($busyStatus['running']);
            Assert::same($busyStatus['exitcode'], -1);

            if ($mode === 'preserve') {
                fwrite($pipes[0], "go\n");
                fclose($pipes[0]);
                fclose($pipes[1]);
                $payload = $done->pop(2.0);
                Assert::same($done->errCode, SWOOLE_CHANNEL_OK);
                $waited = $payload['result'];
                Assert::same($waited['pid'], $pid);
                Assert::same($waited['code'], 9);
                Assert::same($waited['signal'], 0);

                $after = proc_get_status($proc);
                Assert::false($after['running']);
                Assert::same($after['exitcode'], -1);
                Assert::same(proc_close($proc), -1);
                continue;
            }

            Assert::true(Coroutine::cancel($waiterCid));
            $payload = $done->pop(1.0);
            Assert::same($done->errCode, SWOOLE_CHANNEL_OK);
            Assert::false($payload['result']);

            fwrite($pipes[0], "go\n");
            fclose($pipes[0]);
            fclose($pipes[1]);
            $after = wait_for_exit_status($proc);
            Assert::false($after['running']);
            Assert::same($after['exitcode'], 9);
            Assert::same(proc_close($proc), PHP_VERSION_ID >= 80300 ? 9 : -1);
        }
    });
}

// 8. Object destructor running at PHP shutdown after Co\run() stops the child cleanly.
final class ProcessHolder
{
    public $process;
    public array $pipes = [];

    public function __destruct()
    {
        Assert::true(proc_get_status($this->process)['running']);
        Assert::true(proc_terminate($this->process, SIGKILL));
        foreach ($this->pipes as $pipe) {
            if (is_resource($pipe)) {
                fclose($pipe);
            }
        }
        Assert::same(proc_close($this->process), SIGKILL);
        echo "DTOR_OK\n";
    }
}

$shutdownHolder = null;
Coroutine\run(static function () use (&$shutdownHolder): void {
    $shutdownHolder = new ProcessHolder();
    $shutdownHolder->process = start_ready_child('sleep(5);', $shutdownHolder->pipes);
});

echo "DONE\n";
?>
--EXPECT--
DONE
DTOR_OK
