--TEST--
swoole_mongodb: MongoDB socket waits yield to other coroutines and cancel promptly
--SKIPIF--
<?php require __DIR__ . '/native_skipif.inc'; ?>
--FILE--
<?php
declare(strict_types=1);

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\Socket;
use Swoole\Runtime;
use function Swoole\Coroutine\run;

require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/FakeMongoServer.inc';

Runtime::enableCoroutine(SWOOLE_HOOK_MONGODB);

run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    $port = $listener->getsockname()['port'];

    $accepted = false;
    $release = new Channel(1);
    Coroutine::create(function () use ($listener, &$accepted, $release) {
        $conn = $listener->accept(5);
        if ($conn) {
            $accepted = true;
            // Keep the connection open without replying to the MongoDB handshake.
            $release->pop(5);
            $conn->close();
        }
    });

    $manager = new MongoDB\Driver\Manager(
        "mongodb://127.0.0.1:{$port}/?directConnection=true&serverSelectionTimeoutMS=3000&connectTimeoutMS=3000",
        [],
        ['disableClientPersistence' => true]
    );
    $caught = null;
    $cid = Coroutine::create(function () use ($manager, &$caught) {
        try {
            $manager->executeCommand('admin', new MongoDB\Driver\Command(['ping' => 1]))->toArray();
        } catch (Throwable $e) {
            $caught = $e;
        }
    });

    $ticks = 0;
    Coroutine::create(function () use (&$ticks, $cid) {
        while (Coroutine::exists($cid)) {
            Coroutine::sleep(0.01);
            $ticks++;
        }
    });
    Coroutine::sleep(0.3);

    Assert::true($accepted, 'MongoDB driver should connect to the fixture');
    Assert::greaterThan($ticks, 0, 'other coroutines must run while MongoDB waits for I/O');
    Assert::true(Coroutine::cancel($cid));

    $deadline = microtime(true) + 1;
    while (Coroutine::exists($cid) && microtime(true) < $deadline) {
        Coroutine::sleep(0.01);
    }
    Assert::false(Coroutine::exists($cid), 'cancelled MongoDB wait must unwind promptly');
    Assert::true($caught instanceof MongoDB\Driver\Exception\Exception);

    // A cancelled operation must leave the process able to use new native clients cleanly.
    $healthy = new FakeMongoServer();
    $healthy->start();
    try {
        $other = new MongoDB\Driver\Manager(
            "mongodb://127.0.0.1:{$healthy->port}/?directConnection=true&serverSelectionTimeoutMS=2000&connectTimeoutMS=2000",
            [],
            ['disableClientPersistence' => true]
        );
        $reply = $other->executeCommand('admin', new MongoDB\Driver\Command(['ping' => 1]))->toArray();
        Assert::eq(count($reply), 1);
        Assert::eq($reply[0]->ok, 1.0);
    } finally {
        $healthy->stop();
    }
    $release->push(true);
});
echo "Done\n";
?>
--EXPECT--
Done
