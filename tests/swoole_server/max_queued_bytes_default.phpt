--TEST--
swoole_server: by default a busy worker pauses reading instead of queueing a fast sender without limit
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

const LIMIT = 64 * 1024 * 1024;

$pm = new SwooleTest\ProcessManager;
$pm->initFreePorts();

$pm->parentFunc = function ($pid) use ($pm) {
    $client = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort(), $errno, $errstr, 2);
    stream_set_blocking($client, false);
    $chunk = str_repeat('a', 65536);
    $sent = 0;
    $deadline = microtime(true) + 3;
    // The worker handles one chunk every 200 ms: whatever is accepted beyond that is queued by the server.
    while ($sent < LIMIT && microtime(true) < $deadline) {
        $n = @fwrite($client, $chunk);
        if ($n > 0) {
            $sent += $n;
        } else {
            usleep(1000);
        }
    }
    Assert::greaterThan($sent, 0);
    Assert::lessThan($sent, LIMIT);
    fclose($client);
    $pm->kill();
    echo "DONE\n";
};

$pm->childFunc = function () use ($pm) {
    $serv = new Swoole\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_PROCESS);
    $serv->set([
        'worker_num' => 1,
        'reactor_num' => 1,
        'log_file' => '/dev/null',
    ]);
    $serv->on('workerStart', function () use ($pm) {
        $pm->wakeup();
    });
    $serv->on('receive', static function () {
        usleep(200000);
    });
    $serv->start();
};

$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
