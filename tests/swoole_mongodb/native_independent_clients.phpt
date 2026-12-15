--TEST--
swoole_mongodb: independent native clients overlap while other coroutines run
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
        $manager1 = new Manager($uri, [], ['disableClientPersistence' => true]);
        $manager2 = new Manager($uri, [], ['disableClientPersistence' => true]);
        $errors = [];
        $cids = [];
        foreach ([$manager1, $manager2] as $manager) {
            $cids[] = Coroutine::create(function () use ($manager, &$errors) {
                try {
                    $manager->executeCommand('admin', new Command(['ping' => 1]))->toArray();
                } catch (Throwable $e) {
                    $errors[] = $e;
                }
            });
        }
        $ticks = 0;
        Coroutine::create(function () use (&$ticks, $cids) {
            $deadline = microtime(true) + 3;
            while (microtime(true) < $deadline) {
                $alive = false;
                foreach ($cids as $cid) {
                    $alive = $alive || Coroutine::exists($cid);
                }
                if (!$alive) {
                    break;
                }
                Coroutine::sleep(0.01);
                $ticks++;
            }
        });

        Assert::true(mongodb_wait_until(fn() => $tracker->active === 2));
        Assert::greaterThan($tracker->maximum, 1, 'independent clients must overlap');
        Assert::true(mongodb_wait_until(fn() => !Coroutine::exists($cids[0]) && !Coroutine::exists($cids[1])));
        Assert::eq($errors, []);
        Assert::eq($tracker->maximum, 2);
        Assert::eq($tracker->active, 0);
        Assert::greaterThan($ticks, 0, 'other coroutines must keep running during both waits');
    } finally {
        removeSubscriber($tracker);
        $server->stop();
    }
});
echo "Done\n";
?>
--EXPECT--
Done
