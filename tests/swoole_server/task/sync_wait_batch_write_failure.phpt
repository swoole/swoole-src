--TEST--
swoole_server/task: a failed synchronous batch write wakes the waiter and discards temporary results
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_function_not_exist('posix_setrlimit');
skip_if_constant_not_defined('POSIX_RLIMIT_FSIZE');
skip_if_constant_not_defined('SIGXFSZ');
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

$tmpdir = sys_get_temp_dir() . '/swoole_batch_write_' . getmypid();
mkdir($tmpdir);
$pm = new SwooleTest\ProcessManager();
$pm->parentFunc = function () use ($pm) {
    $client = new Swoole\Client(SWOOLE_SOCK_TCP);
    Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 10));
    $client->send('run');
    echo $client->recv();
    $client->close();
    $pm->kill();
};
$pm->childFunc = function () use ($pm, $tmpdir) {
    $server = new Swoole\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
    $server->set([
        'worker_num' => 1,
        'task_worker_num' => 1,
        'task_tmpdir' => $tmpdir,
        'enable_coroutine' => false,
        'log_file' => '/dev/null',
    ]);
    $server->on('workerStart', function ($server) use ($pm) {
        if ($server->taskworker) {
            Assert::true(Swoole\Process::signal(SIGXFSZ, SIG_IGN));
        } else {
            $pm->wakeup();
        }
    });
    $server->on('receive', function ($server, $fd) use ($tmpdir) {
        // The first three limits allow zero bytes, a partial header, and a partial body.
        $cases = [[0], [1], [64], ['pack'], ['open'], ['open-large'], ['large', 0, 'no-reply']];
        // Darwin checks RLIMIT_FSIZE before applying O_APPEND, so a freshly opened
        // descriptor can still append to a batch that already exceeds the limit.
        if (PHP_OS_FAMILY !== 'Darwin') {
            // The large result fits in its own file, but its descriptor cannot be appended to the batch.
            $cases[] = array_merge(array_fill(0, 8, 'inline'), [8192]);
        }
        foreach ($cases as $tasks) {
            $start = microtime(true);
            $result = $server->taskWaitMulti($tasks, 5);
            $error = swoole_last_error();
            Assert::false($result);
            Assert::greaterThan($error, 0);
            Assert::notSame($error, SWOOLE_ERROR_TASK_TIMEOUT);
            Assert::lessThan(microtime(true) - $start, 3);
            Assert::same($server->taskWaitMulti(['ok'], 5), ['ok']);
            Assert::same(glob($tmpdir . '/*'), []);
        }
        $server->send($fd, "DONE\n");
    });
    $server->on('task', function ($server, $id, $source, $data) use ($tmpdir) {
        if ($data === 'no-reply') {
            return;
        }
        if ($data === 'open' || $data === 'open-large') {
            Assert::true(unlink(glob($tmpdir . '/*')[0]));
            // Opening the batch file may fail after the private result file has been written.
            Assert::false($server->finish($data === 'open-large' ? str_repeat('L', 65536) : 'missing batch file'));
            return;
        }
        if ($data === 'inline') {
            return str_repeat('I', 1024);
        }
        if ($data === 'large') {
            return str_repeat('L', 65536);
        }
        if ($data === 'ok') {
            return $data;
        }
        $limits = posix_getrlimit();
        $soft = $limits['soft filesize'] === 'unlimited' ? POSIX_RLIMIT_INFINITY : $limits['soft filesize'];
        $hard = $limits['hard filesize'] === 'unlimited' ? POSIX_RLIMIT_INFINITY : $limits['hard filesize'];
        try {
            $limit = $data === 'pack' ? 0 : $data;
            Assert::true(posix_setrlimit(POSIX_RLIMIT_FSIZE, $limit, $hard));
            Assert::false($server->finish(str_repeat('x', $data === 'pack' ? 65536 : max(1024, $limit))));
        } finally {
            Assert::true(posix_setrlimit(POSIX_RLIMIT_FSIZE, $soft, $hard));
        }
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
array_map('unlink', glob($tmpdir . '/*'));
rmdir($tmpdir);
?>
--EXPECT--
DONE
