--TEST--
swoole_process: sigaction signal raised before Event::wait() wakes idle reactor
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Event;
use Swoole\Process;

$process = new Process(function () {
    // Exercise the native sigaction backend on Linux as well as BSD/macOS.
    swoole_async_set([
        'enable_signalfd' => false,
        'enable_kqueue' => false,
        'wait_signal' => true,
    ]);

    $handled = false;
    Process::signal(SIGUSR1, function () use (&$handled) {
        $handled = true;
        Process::signal(SIGUSR1, null);
    });

    // Thread-context builds register the signal in a deferred task; flush it before raising.
    Event::defer(function () {});
    Event::dispatch();

    // Raise before entering Event::wait() with no timers or other events in the loop.
    Process::kill(getmypid(), SIGUSR1);
    Event::wait();
    exit($handled ? 0 : 1);
});

$pid = $process->start();
Assert::greaterThan($pid, 0);

// Watchdog lives in the parent process so no timer masks a stalled idle reactor in the child.
$status = null;
for ($i = 0; $i < 300; $i++) {
    $status = Process::wait(false);
    if ($status) {
        break;
    }
    usleep(10000);
}
if (!$status) {
    Process::kill($pid, SIGKILL);
    $status = Process::wait();
}

Assert::same($status['signal'], 0);
Assert::same($status['code'], 0);
echo "DONE\n";
?>
--EXPECT--
DONE
