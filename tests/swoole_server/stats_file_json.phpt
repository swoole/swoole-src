--TEST--
swoole_server: stats_file [json]
--SKIPIF--
<?php require  __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use function Swoole\Coroutine\run;

$statsFile = tempnam(sys_get_temp_dir(), 'swoole-stats-');
unlink($statsFile);
define('STATS_FILE', $statsFile . '.json');
$rm_fn = function () {
    if (is_file(STATS_FILE)) {
        unlink(STATS_FILE);
    }
};
$rm_fn();

$pm = new ProcessManager;
$pm->initFreePorts(1);

$pm->parentFunc = function ($pid) use ($pm) {
    run(function () use ($pm, $pid) {
        httpRequest('http://127.0.0.1:' . $pm->getFreePort(0));
        $deadline = microtime(true) + 5;
        do {
            $stats = json_decode(@file_get_contents(STATS_FILE) ?: '', true);
            if (is_array($stats)) {
                break;
            }
            Co::sleep(0.01);
        } while (microtime(true) < $deadline);
        Assert::isArray($stats);
        assert_server_stats($stats);
    });
    echo "\n";
    $pm->kill();
};

$pm->childFunc = function () use ($pm) {
    $mode = SERVER_MODE_RANDOM;
    $worker_num = rand(1, 4);
    phpt_var_dump("mode: $mode\nworker_num: $worker_num\n");
    $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(0), $mode);
    $server->set([
        'stats_file' => STATS_FILE,
        'log_file' => DEV_NULL,
        'worker_num' => $worker_num,
    ]);
    $server->on('WorkerStart', function ($serv, $workerId) use ($pm) {
        if ($workerId === 0) {
            $pm->wakeup();
        }
    });
    $server->on('request', function ($request, $response) {
        $response->end("<h1>Hello Swoole. #" . rand(1000, 9999) . "</h1>");
    });
    $server->start();
};

$pm->childFirst();
$pm->run();
$rm_fn();
?>
--EXPECT--
