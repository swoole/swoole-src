--TEST--
swoole_mongodb: independent native clients overlap queries against a real server
--SKIPIF--
<?php require __DIR__ . '/server_skipif.inc'; ?>
--FILE--
<?php
declare(strict_types=1);

use function MongoDB\Driver\Monitoring\addSubscriber;
use function MongoDB\Driver\Monitoring\removeSubscriber;
use MongoDB\Driver\Query;
use Swoole\Coroutine;
use Swoole\Runtime;
use function Swoole\Coroutine\run;

require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/MongoDBUtil.inc';

Runtime::enableCoroutine(SWOOLE_HOOK_MONGODB);

run(function () {
    $managers = [MongoDBUtil::manager(false), MongoDBUtil::manager(false)];
    $collection = MongoDBUtil::collection();
    MongoDBUtil::seed($managers[0], $collection, 1);
    foreach ($managers as $manager) {
        $manager->executeCommand('admin', new MongoDB\Driver\Command(['ping' => 1]))->toArray();
    }
    $tracker = new MongoDBCommandTracker();
    $completed = 0;
    $ticks = 0;
    $cids = [];
    addSubscriber($tracker);
    try {
        foreach ($managers as $manager) {
            $cids[] = Coroutine::create(function () use ($manager, $collection, &$completed) {
                $query = new Query(['$where' => 'function () { sleep(100); return true; }'], ['limit' => 1]);
                $rows = $manager->executeQuery(MongoDBUtil::database() . '.' . $collection, $query)->toArray();
                if (count($rows) !== 1 || $rows[0]->_id !== 0) {
                    throw new RuntimeException('Unexpected MongoDB query result');
                }
                $completed++;
            });
        }
        $ticker = Coroutine::create(function () use (&$completed, &$ticks, $tracker) {
            while ($completed !== 2) {
                Coroutine::sleep(0.001);
                if ($tracker->active > 0) {
                    $ticks++;
                }
            }
        });
        Assert::true(mongodb_wait_until(fn() => $completed === 2 || !Coroutine::exists($cids[0]) && !Coroutine::exists($cids[1]), 5));
        Assert::eq($completed, 2);
        Assert::eq($tracker->maximum, 2);
        Assert::eq($tracker->active, 0);
        Assert::greaterThan($ticks, 0);
        Coroutine::cancel($ticker);
    } finally {
        removeSubscriber($tracker);
        MongoDBUtil::drop($managers[0], $collection);
    }
});
echo "Done\n";
?>
--EXPECT--
Done
