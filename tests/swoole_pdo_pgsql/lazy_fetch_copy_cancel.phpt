--TEST--
swoole_pdo_pgsql: canceling PHP 8.5 lazy COPY cleanup retires the connection
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
skip_if_php_version_lower_than('8.5');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';

use Swoole\Coroutine;
use Swoole\Process;
use Swoole\Runtime;

$process = new Process(function () {
    Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);

    Coroutine\run(function () {
        $pdo = pdo_pgsql_test_inc::create();
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
        $pdo->setAttribute(PDO::ATTR_PREFETCH, 0);
        Assert::same($pdo->exec('CREATE TEMPORARY TABLE lazy_fetch_copy_cancel (i int)'), 0);

        $stmt = $pdo->prepare(
            "COPY (SELECT repeat('x', 32768), pg_sleep(CASE WHEN i = 1 THEN 0 ELSE 0.4 END) " .
            'FROM generate_series(1, 2) AS g(i)) TO STDOUT'
        );

        $executed = null;
        $cid = Coroutine::create(function () use ($stmt, &$executed) {
            $executed = $stmt->execute();
        });

        Coroutine::sleep(0.05);
        Assert::true(Coroutine::cancel($cid));
        Assert::false($executed);
        Assert::same($stmt->errorCode(), '08006');

        $start = microtime(true);
        Assert::false($pdo->pgsqlCopyToArray('lazy_fetch_copy_cancel'));
        $elapsed = microtime(true) - $start;

        Assert::same($pdo->errorCode(), '08006');
        Assert::lessThan($elapsed, 1.0);
    });
});

$pid = $process->start();
Assert::greaterThan($pid, 0);

$deadline = microtime(true) + 10.0;
$status = false;
while (microtime(true) < $deadline) {
    $status = Process::wait(false);
    if ($status !== false) {
        break;
    }
    usleep(20000);
}

if ($status === false) {
    Process::kill($pid, SIGKILL);
    Process::wait(true);
    Assert::true(false, 'child process timed out waiting on canceled COPY cleanup');
}

Assert::same($status['pid'], $pid);
Assert::same($status['code'], 0);
Assert::same($status['signal'], 0);

echo "DONE\n";
?>
--EXPECT--
DONE
