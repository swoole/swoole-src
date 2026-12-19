--TEST--
swoole_server/task: a completion callback can submit a batch of tasks before it is released
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

$pm = new SwooleTest\ProcessManager();
$pm->parentFunc = function () use ($pm) {
    $client = new Swoole\Client(SWOOLE_SOCK_TCP);
    Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 10));
    Assert::same($client->send('run'), 3);
    Assert::same($client->recv(), 'OK');
    $client->close();
    $pm->kill();
};
$pm->childFunc = function () use ($pm) {
    $server = new Swoole\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS);
    $server->set([
        'worker_num' => 1,
        'task_worker_num' => 2,
        'enable_coroutine' => true,
        'log_file' => '/dev/null',
    ]);
    $server->on('WorkerStart', function ($server, $id) use ($pm) {
        if ($id === 0) {
            $pm->wakeup();
        }
    });
    $server->on('Task', function ($server, $id, $source, $data) {
        return $data;
    });
    $server->on('Receive', function ($server, $fd) {
        $batch = array_map('strval', range(1, 64));
        $done = new Swoole\Coroutine\Channel(count($batch));
        $owner = new stdClass();
        $weak = WeakReference::create($owner);
        $server->task('start', -1, function ($server) use ($owner, $batch, $done) {
            foreach ($batch as $item) {
                $server->task($item, -1, function ($server, $id, $result) use ($item, $done) {
                    Assert::same($result, $item);
                    $done->push($id);
                });
            }
        });
        unset($owner);
        $ids = [];
        foreach ($batch as $_) {
            $id = $done->pop(5);
            Assert::true(is_int($id));
            $ids[$id] = true;
        }
        Assert::count($ids, count($batch));
        Assert::null($weak->get());
        Assert::same($server->taskCo($batch, 5), $batch);
        $server->send($fd, 'OK');
    });
    $server->start();
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
