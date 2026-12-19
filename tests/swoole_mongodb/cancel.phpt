--TEST--
swoole_mongodb: cancelling an owner and a waiter leaves the native client usable
--SKIPIF--
<?php require __DIR__ . '/server_skipif.inc'; ?>
--FILE--
<?php
declare(strict_types=1);

use function MongoDB\Driver\Monitoring\addSubscriber;
use function MongoDB\Driver\Monitoring\removeSubscriber;
use MongoDB\Driver\Command;
use MongoDB\Driver\Query;
use Swoole\Coroutine;
use Swoole\Runtime;
use function Swoole\Coroutine\run;

require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/MongoDBUtil.inc';

Runtime::enableCoroutine(SWOOLE_HOOK_MONGODB);

run(function () {
    $manager = MongoDBUtil::manager();
    $collection = MongoDBUtil::collection();
    MongoDBUtil::seed($manager, $collection, 1);
    $tracker = new MongoDBCommandTracker();
    addSubscriber($tracker);
    try {
        $owner_error = null;
        $waiter_error = null;
        $owner = Coroutine::create(function () use ($manager, $collection, &$owner_error) {
            try {
                $query = new Query(['$where' => 'function () { sleep(200); return true; }'], ['limit' => 1]);
                $manager->executeQuery(MongoDBUtil::database() . '.' . $collection, $query)->toArray();
            } catch (Throwable $e) {
                $owner_error = $e;
            }
        });
        Assert::true(mongodb_wait_until(fn() => $tracker->started >= 1));
        $waiter = Coroutine::create(function () use ($manager, &$waiter_error) {
            try {
                $manager->executeCommand('admin', new Command(['ping' => 1]))->toArray();
            } catch (Throwable $e) {
                $waiter_error = $e;
            }
        });
        Coroutine::sleep(0.02);

        $cancel_start = microtime(true);
        Assert::true(Coroutine::cancel($waiter, true));
        Assert::true(Coroutine::cancel($owner, true));
        Assert::true(mongodb_wait_until(fn() => !Coroutine::exists($waiter) && !Coroutine::exists($owner), 2));
        Assert::lessThan(microtime(true) - $cancel_start, 0.15);
        Assert::true($waiter_error instanceof Throwable);
        Assert::true($owner_error instanceof Throwable);

        $rows = $manager->executeQuery(MongoDBUtil::database() . '.' . $collection, new Query([]))->toArray();
        Assert::eq(count($rows), 1);
        Assert::eq($rows[0]->_id, 0);
    } finally {
        removeSubscriber($tracker);
        MongoDBUtil::drop($manager, $collection);
    }
});
echo "Done\n";
?>
--EXPECT--
Done
