--TEST--
swoole_server: UDP receive loop survives an onPacket handler that grows the thread-local buffer
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

// A task result larger than the 128 KiB thread-local buffer makes taskwait() reallocate it while the
// reactor's UDP loop still holds a pointer into the old block; the next queued datagram was then
// written into freed memory.
const RESULT_SIZE = 300 * 1024;
$port = get_one_free_port();
$pm = new SwooleTest\ProcessManager;

$pm->parentFunc = function ($pid) use ($port) {
    $client = new Swoole\Client(SWOOLE_SOCK_UDP, SWOOLE_SOCK_SYNC);
    Assert::true($client->connect('127.0.0.1', $port));
    $payloads = [str_repeat('A', 1000), str_repeat('B', 2000), str_repeat('C', 3000)];
    foreach ($payloads as $payload) {
        Assert::same($client->send($payload), strlen($payload));
    }
    $replies = [];
    for ($i = 0; $i < count($payloads); $i++) {
        $reply = $client->recv();
        Assert::true(is_string($reply), "reply {$i} missing");
        $replies[] = $reply;
    }
    sort($replies);
    $expected = array_map(fn ($p) => md5($p) . ':' . RESULT_SIZE, $payloads);
    sort($expected);
    Assert::same($replies, $expected);
    Swoole\Process::kill($pid);
    echo "DONE\n";
};

$pm->childFunc = function () use ($pm, $port) {
    $serv = new Swoole\Server('127.0.0.1', $port, SWOOLE_BASE, SWOOLE_SOCK_UDP);
    // A blocking handler keeps the reactor inside its receive loop while taskwait() grows the buffer.
    $serv->set(['worker_num' => 1, 'task_worker_num' => 1, 'enable_coroutine' => false, 'log_file' => '/dev/null']);
    $serv->on('workerStart', function ($serv, $worker_id) use ($pm) {
        if ($worker_id === 0) {
            $pm->wakeup();
        }
    });
    $serv->on('task', function ($serv, $task_id, $src_worker_id, $data) {
        return str_repeat('x', RESULT_SIZE);
    });
    $serv->on('packet', function ($serv, $data, $client) {
        $result = $serv->taskwait('grow');
        $serv->sendto($client['address'], $client['port'], md5($data) . ':' . strlen($result));
    });
    $serv->start();
};

$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
