--TEST--
swoole_runtime/proc: native status collection wakes pending waitPid promptly on ECHILD
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_win();
skip_if_function_not_exist('proc_open');
skip('covers the SIGCHLD wait backend', defined('SWOOLE_IOURING_DEFAULT'));
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\System;

function start_native_child(int $exitCode, array &$pipes): mixed
{
    $process = proc_open(
        [PHP_BINARY, '-n', '-r', "echo \"ready\\n\"; flush(); fgets(STDIN); exit({$exitCode});"],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w']],
        $pipes
    );
    Assert::true(is_resource($process));
    Assert::same(get_resource_type($process), 'process');
    Assert::same(fgets($pipes[1]), "ready\n");
    return $process;
}

function poll_native_exit_without_yield($process, float $timeout = 2.0): array
{
    $deadline = microtime(true) + $timeout;
    do {
        $status = proc_get_status($process);
        if (!$status['running']) {
            return $status;
        }
    } while (microtime(true) < $deadline);

    throw new RuntimeException('Native child did not exit before deadline');
}

$echild = defined('PCNTL_ECHILD') ? PCNTL_ECHILD : 10;

$cases = [
    ['code' => 11, 'timeout' => 2.0, 'mode' => 'status'],
    ['code' => 13, 'timeout' => -1.0, 'mode' => 'close'],
];

$processes = [];
foreach ($cases as $index => $case) {
    $pipes = [];
    $proc = start_native_child($case['code'], $pipes);
    $processes[$index] = [
        'proc' => $proc,
        'pipes' => $pipes,
        'pid' => proc_get_status($proc)['pid'],
        'code' => $case['code'],
        'timeout' => $case['timeout'],
        'mode' => $case['mode'],
    ];
}

Coroutine\run(static function () use ($processes, $echild): void {
    foreach ($processes as $entry) {
        $proc = $entry['proc'];
        $pipes = $entry['pipes'];
        $pid = $entry['pid'];
        $code = $entry['code'];
        $timeout = $entry['timeout'];

        $done = new Channel(1);
        $waiterCid = Coroutine::create(static function () use ($pid, $timeout, $done): void {
            $result = $timeout > 0 ? System::waitPid($pid, $timeout) : System::waitPid($pid);
            $done->push([
                'result' => $result,
                'error' => swoole_last_error(),
            ]);
        });

        fwrite($pipes[0], "go\n");
        fclose($pipes[0]);

        if ($entry['mode'] === 'status') {
            $status = poll_native_exit_without_yield($proc);
            Assert::false($status['running']);
            Assert::same($status['exitcode'], $code);
        } else {
            fclose($pipes[1]);
            Assert::same(proc_close($proc), $code);
        }

        $payload = $done->pop(0.5);
        if ($done->errCode !== SWOOLE_CHANNEL_OK) {
            Coroutine::cancel($waiterCid);
        }
        Assert::same($done->errCode, SWOOLE_CHANNEL_OK);
        Assert::isArray($payload);
        Assert::false($payload['result']);
        Assert::same($payload['error'], $echild);

        // Waiter must be removed so another waitPid sees ECHILD rather than EBUSY.
        Assert::false(System::waitPid($pid, 0.05));
        Assert::same(swoole_last_error(), $echild);

        if ($entry['mode'] === 'status') {
            fclose($pipes[1]);
            Assert::same(proc_close($proc), PHP_VERSION_ID >= 80300 ? $code : -1);
        }
    }
});

echo "DONE\n";
?>
--EXPECT--
DONE
