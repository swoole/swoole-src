--TEST--
swoole_mongodb: concurrent getMore and early cursor destruction preserve results
--SKIPIF--
<?php require __DIR__ . '/server_skipif.inc'; ?>
--FILE--
<?php
declare(strict_types=1);

use MongoDB\Driver\Query;
use Swoole\Coroutine;
use Swoole\Runtime;
use function Swoole\Coroutine\run;

require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/MongoDBUtil.inc';

Runtime::enableCoroutine(SWOOLE_HOOK_MONGODB);

run(function () {
    $managers = [MongoDBUtil::manager(), MongoDBUtil::manager()];
    $collection = MongoDBUtil::collection();
    MongoDBUtil::seed($managers[0], $collection, 12);
    $cids = [];
    $results = [];
    try {
        foreach ($managers as $index => $manager) {
            $cids[] = Coroutine::create(function () use ($manager, $collection, $index, &$results) {
                $query = new Query([], ['batchSize' => 1, 'sort' => ['_id' => 1]]);
                $cursor = $manager->executeQuery(MongoDBUtil::database() . '.' . $collection, $query);
                $ids = [];
                foreach ($cursor as $document) {
                    $ids[] = $document->_id;
                    Coroutine::sleep(0.001);
                }
                $results[$index] = $ids === range(0, 11);
                $cursor = $manager->executeQuery(MongoDBUtil::database() . '.' . $collection, $query);
                unset($cursor);
            });
        }
        Assert::true(mongodb_wait_until(fn() => !Coroutine::exists($cids[0]) && !Coroutine::exists($cids[1])));
        ksort($results);
        Assert::eq($results, [true, true]);
    } finally {
        MongoDBUtil::drop($managers[0], $collection);
    }
});
echo "Done\n";
?>
--EXPECT--
Done
