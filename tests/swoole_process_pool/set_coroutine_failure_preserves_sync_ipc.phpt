--TEST--
swoole_process_pool: rejected coroutine configuration preserves synchronous socket IPC
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Client;
use Swoole\Coroutine;
use Swoole\Process\Pool;

Assert::setThrowException(true);
$pm = new ProcessManager();
$pm->parentFunc = static function () use ($pm) {
    try {
        $client = new Client(SWOOLE_SOCK_TCP);
        $client->set([
            'open_length_check' => true,
            'package_length_type' => 'N',
            'package_length_offset' => 0,
            'package_body_offset' => 4,
        ]);
        Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 5));
        Assert::same($client->send(pack('N', 7) . 'request'), 11);
        Assert::same($client->recv(), pack('N', 2) . 'OK');
        $client->close();
    } finally {
        $pm->kill();
    }
};
$pm->childFunc = static function () use ($pm) {
    $pool = new Pool(1, SWOOLE_IPC_SOCKET);
    try {
        $pool->set(['enable_coroutine' => true, 'max_package_size' => 1]);
        Assert::true(false, 'Invalid configuration must be rejected');
    } catch (Error $error) {
        Assert::contains($error->getMessage(), '$ipc_type');
    }
    // Do not reset the coroutine or packet-size options: the failed set() must leave both intact.
    Assert::true($pool->listen('127.0.0.1', $pm->getFreePort()));
    $pool->on('WorkerStart', static function () use ($pm) {
        Assert::same(Coroutine::getCid(), -1);
        $pm->wakeup();
    });
    $pool->on('Message', static function (Pool $pool, string $message) {
        Assert::same(Coroutine::getCid(), -1);
        Assert::same($message, 'request');
        Assert::true($pool->write('OK'));
    });
    $pool->start();
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
