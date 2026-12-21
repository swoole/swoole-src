--TEST--
swoole_server/task: taskCo keeps result positions when some tasks fail to pack
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php

require __DIR__ . '/../../include/bootstrap.php';

$pm     = new SwooleTest\ProcessManager();
$tmpdir = sys_get_temp_dir() . '/sw-task-pack-' . getmypid();
$pm->parentFunc = function () use ($pm) {
    $client = new Swoole\Client(SWOOLE_SOCK_TCP);
    Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 10));
    $client->send('run');
    Assert::same($client->recv(), 'OK');
    $client->close();
    $pm->kill();
};
$pm->childFunc = function () use ($pm, $tmpdir) {
    $server = new Swoole\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS);
    Assert::true($server->set([
        'worker_num'       => 1,
        'task_worker_num'  => 2,
        'enable_coroutine' => true,
        'log_file'         => '/dev/null',
        'task_tmpdir'      => $tmpdir,
    ]));
    $server->on('workerStart', function ($server, $id) use ($pm) {
        if ($id === 0) {
            $pm->wakeup();
        }
    });
    $server->on('receive', function ($server, $fd) use ($tmpdir) {
        // The directory was valid at set() time. Remove it now so only oversized tasks,
        // which need a temporary file, fail to pack; inline tasks can still complete.
        Assert::true(rmdir($tmpdir));
        $big     = str_repeat('L', 65536);
        $results = $server->taskCo(['first' => 's0', 'bad' => $big, 8 => 's2', -3 => $big, 'last' => 's4'], 5);

        Assert::isArray($results);
        Assert::count($results, 5);
        Assert::same(array_keys($results), ['first', 'bad', 8, -3, 'last']);
        Assert::same($results['first'], 'done: s0');
        Assert::false($results['bad']);
        Assert::same($results[8], 'done: s2');
        Assert::false($results[-3]);
        Assert::same($results['last'], 'done: s4');
        Assert::false(@$server->taskCo([$big, $big], 5));
        Assert::same(swoole_last_error(), SWOOLE_ERROR_TASK_DISPATCH_FAIL);
        Assert::same($server->taskCo(['ok' => 'after'], 5), ['ok' => 'done: after']);
        $server->send($fd, 'OK');
    });
    $server->on('task', function ($server, $id, $source, $data) {
        return "done: {$data}";
    });
    $server->on('finish', function () {});
    $server->start();
};
$pm->childFirst();
try {
    $pm->run();
} finally {
    @rmdir($tmpdir);
}
echo "DONE\n";
?>
--EXPECTF--
Warning: Swoole\Server::taskCo(): large task pack failed in %s on line %d

Warning: Swoole\Server::taskCo(): failed to pack task in %s on line %d

Warning: Swoole\Server::taskCo(): large task pack failed in %s on line %d

Warning: Swoole\Server::taskCo(): failed to pack task in %s on line %d
DONE
