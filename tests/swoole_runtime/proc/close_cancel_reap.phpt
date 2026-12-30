--TEST--
swoole_runtime/proc: reap canceled hooked proc_close child without stealing unrelated children
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_win();
skip_if_function_not_exist('proc_open');
skip(
    'covers the SIGCHLD wait backend',
    defined('SWOOLE_IOURING_DEFAULT') || class_exists(Swoole\Thread::class, false)
);
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\System;
use Swoole\Process;

$echild = defined('PCNTL_ECHILD') ? PCNTL_ECHILD : 10;

// Open an unrelated native child before entering Co\run().
$unrelated = proc_open(
    [PHP_BINARY, '-n', '-r', 'echo "ready\n"; flush(); fgets(STDIN); exit(13);'],
    [0 => ['pipe', 'r'], 1 => ['pipe', 'w']],
    $unrelatedPipes
);
Assert::true(is_resource($unrelated));
Assert::same(fgets($unrelatedPipes[1]), "ready\n");

Coroutine\run(static function () use ($unrelated, $unrelatedPipes, $echild): void {
    [$gateParent, $gateChild] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
    $canceled = proc_open(
        [PHP_BINARY, '-n', '-r', 'echo "ready\n"; flush(); $f = fopen("php://fd/3", "r"); fgets($f); exit(7);'],
        [1 => ['pipe', 'w'], 3 => $gateChild],
        $canceledPipes
    );
    fclose($gateChild);
    Assert::true(is_resource($canceled));
    Assert::same(fgets($canceledPipes[1]), "ready\n");
    $canceledPid = proc_get_status($canceled)['pid'];
    Assert::greaterThan($canceledPid, 0);

    $closed = new Channel(1);
    $closeCid = Coroutine::create(static function () use ($canceled, $canceledPipes, $closed): void {
        fclose($canceledPipes[1]);
        $result = proc_close($canceled);
        $closed->push(['result' => $result, 'error' => swoole_last_error()]);
    });

    Assert::true(Coroutine::cancel($closeCid));
    $payload = $closed->pop(1.0);
    Assert::same($closed->errCode, SWOOLE_CHANNEL_OK);
    Assert::same($payload['result'], -1);
    Assert::same($payload['error'], SWOOLE_ERROR_CO_CANCELED);
    Assert::throws(static fn () => proc_get_status($canceled), TypeError::class);

    // Release the unrelated native child first and verify SIGCHLD reaping does not steal it.
    fwrite($unrelatedPipes[0], "go\n");
    fclose($unrelatedPipes[0]);
    Assert::same(stream_get_contents($unrelatedPipes[1]), '');
    fclose($unrelatedPipes[1]);
    Coroutine::sleep(0.05);

    $deadline = microtime(true) + 2.0;
    do {
        $unrelatedStatus = proc_get_status($unrelated);
        if (!$unrelatedStatus['running']) {
            break;
        }
        Coroutine::sleep(0.01);
    } while (microtime(true) < $deadline);
    Assert::false($unrelatedStatus['running']);
    Assert::same($unrelatedStatus['exitcode'], 13);
    Assert::same(proc_close($unrelated), PHP_VERSION_ID >= 80300 ? 13 : -1);

    // Release the canceled child and keep the event loop alive without an explicit wait.
    fwrite($gateParent, "go\n");
    fclose($gateParent);

    $reaped = false;
    $deadline = microtime(true) + 1.5;
    while (microtime(true) < $deadline) {
        if (!Process::kill($canceledPid, 0)) {
            $reaped = true;
            break;
        }
        Coroutine::sleep(0.02);
    }
    Assert::true($reaped, 'Canceled proc_close child was not reaped while the event loop remained active');

    Assert::false(System::waitPid($canceledPid, 0.05));
    Assert::same(swoole_last_error(), $echild);
});

echo "DONE\n";
?>
--EXPECT--
DONE
