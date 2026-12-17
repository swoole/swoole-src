--TEST--
swoole_mongodb: forked children clean up inherited MongoDB runtime lock state without warnings
--SKIPIF--
<?php
require __DIR__ . '/native_skipif.inc';
skip_if_extension_not_exist('posix');
?>
--FILE--
<?php
declare(strict_types=1);

use MongoDB\Driver\Command;
use MongoDB\Driver\Manager;
use Swoole\Process;
use Swoole\Runtime;
use function Swoole\Coroutine\run;

require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/FakeMongoServer.inc';

Runtime::enableCoroutine(SWOOLE_HOOK_MONGODB);

run(function () {
    $server = new FakeMongoServer();
    $server->start();
    try {
        $uri = "mongodb://127.0.0.1:{$server->port}/?directConnection=true&serverSelectionTimeoutMS=2000&connectTimeoutMS=2000";
        $manager = new Manager($uri);
        $reply = $manager->executeCommand('admin', new Command(['ping' => 1]))->toArray();
        Assert::eq($reply[0]->ok, 1.0);
    } finally {
        $server->stop();
    }
});

// Fork a child that exits without acquiring any MongoDB locks (exercises rshutdown fork check).
$child1 = new Process(function (Process $proc) {
    $proc->exit(0);
}, true, SOCK_DGRAM, false);
$pid1 = $child1->start();
Assert::greaterThan($pid1, 0);
$status1 = Process::wait(true);
Assert::eq($status1['pid'], $pid1);
Assert::eq($status1['code'], 0);

// Fork a child that uses MongoDB natively inside its own coroutine scheduler.
$child2 = new Process(function (Process $proc) {
    Runtime::enableCoroutine(SWOOLE_HOOK_MONGODB);
    $server = new FakeMongoServer();
    $server->start();
    try {
        $uri = "mongodb://127.0.0.1:{$server->port}/?directConnection=true&serverSelectionTimeoutMS=2000&connectTimeoutMS=2000";
        $manager = new Manager($uri, [], ['disableClientPersistence' => true]);
        $reply = $manager->executeCommand('admin', new Command(['ping' => 1]))->toArray();
        if (count($reply) !== 1 || $reply[0]->ok !== 1.0) {
            $proc->exit(1);
        }
    } finally {
        $server->stop();
    }
    $proc->exit(0);
}, true, SOCK_DGRAM, true);
$pid2 = $child2->start();
Assert::greaterThan($pid2, 0);
$status2 = Process::wait(true);
Assert::eq($status2['pid'], $pid2);
Assert::eq($status2['code'], 0);

echo "Done\n";
?>
--EXPECT--
Done
