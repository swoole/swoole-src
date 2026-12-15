--TEST--
swoole_mongodb: Managers sharing a persistent client serialize commands without blocking other coroutines
--SKIPIF--
<?php require __DIR__ . '/native_skipif.inc'; ?>
--FILE--
<?php
declare(strict_types=1);

use MongoDB\Driver\Command;
use MongoDB\Driver\Manager;
use function MongoDB\Driver\Monitoring\addSubscriber;
use function MongoDB\Driver\Monitoring\removeSubscriber;
use Swoole\Coroutine;
use Swoole\Runtime;
use function Swoole\Coroutine\run;

require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/FakeMongoServer.inc';
require __DIR__ . '/MongoDBUtil.inc';

Runtime::enableCoroutine(SWOOLE_HOOK_MONGODB);

run(function () {
    $server = new FakeMongoServer();
    $server->delays = ['ping' => 0.2];
    $server->start();
    $tracker = new MongoDBCommandTracker();
    addSubscriber($tracker);
    try {
        $uri = "mongodb://127.0.0.1:{$server->port}/?directConnection=true&serverSelectionTimeoutMS=3000&connectTimeoutMS=3000";
        $manager1 = new Manager($uri);
        $manager2 = new Manager($uri);
        $errors = [];
        $run = function (Manager $manager) use (&$errors) {
            try {
                $manager->executeCommand('admin', new Command(['ping' => 1]))->toArray();
            } catch (Throwable $e) {
                $errors[] = $e;
            }
        };

        $cid1 = Coroutine::create(function () use ($run, $manager1) {
            $run($manager1);
        });
        Assert::true(mongodb_wait_until(fn() => $tracker->started === 1));

        $cid2 = Coroutine::create(function () use ($run, $manager2) {
            $run($manager2);
        });
        $ticks = 0;
        $ticker = Coroutine::create(function () use (&$ticks, $cid1, $cid2) {
            while (Coroutine::exists($cid1) || Coroutine::exists($cid2)) {
                Coroutine::sleep(0.01);
                $ticks++;
            }
        });
        Coroutine::sleep(0.05);

        Assert::eq($tracker->started, 1, 'a shared persistent client must serialize commands');
        Assert::eq($tracker->active, 1);
        Assert::true(mongodb_wait_until(fn() => !Coroutine::exists($cid1) && !Coroutine::exists($cid2)));
        Assert::eq($errors, []);
        Assert::eq($tracker->started, 2);
        Assert::eq($tracker->maximum, 1, 'commands on a shared client must not overlap');
        Assert::eq($tracker->active, 0);
        Assert::eq($server->commandCounts['ping'] ?? 0, 2);
        Assert::greaterThan($ticks, 0, 'other coroutines must keep running during the wait');
    } finally {
        removeSubscriber($tracker);
        $server->stop();
    }
});
echo "Done\n";
?>
--EXPECT--
Done
