--TEST--
swoole_mongodb: cancelling one client does not misclassify a real network error on another client
--SKIPIF--
<?php require __DIR__ . '/native_skipif.inc'; ?>
--FILE--
<?php
declare(strict_types=1);

use MongoDB\Driver\Command;
use MongoDB\Driver\Exception\ConnectionException;
use MongoDB\Driver\Exception\Exception as MongoException;
use MongoDB\Driver\Manager;
use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\Socket;
use Swoole\Runtime;
use function Swoole\Coroutine\run;

require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/FakeMongoServer.inc';
require __DIR__ . '/MongoDBUtil.inc';

Runtime::enableCoroutine(SWOOLE_HOOK_MONGODB);

run(function () {
    $server = new FakeMongoServer();
    $server->closeOnCommands = ['dropConnection' => true];
    $server->start();

    $stalling = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($stalling->bind('127.0.0.1', 0));
    Assert::true($stalling->listen());
    $stall_port = $stalling->getsockname()['port'];

    $handshakeReceived = false;
    $release = new Channel(1);
    Coroutine::create(function () use ($stalling, &$handshakeReceived, $release) {
        $conn = $stalling->accept(5);
        if ($conn) {
            if ($conn->recv(16, 5)) {
                $handshakeReceived = true;
            }
            $release->pop(5);
            $conn->close();
        }
    });

    try {
        // Establish client B first so its socket is already handshaken and ready.
        $clientB = new Manager(
            "mongodb://127.0.0.1:{$server->port}/?directConnection=true&serverSelectionTimeoutMS=2000&connectTimeoutMS=2000",
            [],
            ['disableClientPersistence' => true]
        );
        $reply = $clientB->executeCommand('admin', new Command(['ping' => 1]))->toArray();
        Assert::eq($reply[0]->ok, 1.0);

        // Cancel client A while waiting inside topology scan / handshake (mongoc_async_run).
        $clientA = new Manager(
            "mongodb://127.0.0.1:{$stall_port}/?directConnection=true&serverSelectionTimeoutMS=3000&connectTimeoutMS=3000",
            [],
            ['disableClientPersistence' => true]
        );
        $cancelError = null;
        $cidA = Coroutine::create(function () use ($clientA, &$cancelError) {
            try {
                $clientA->executeCommand('admin', new Command(['ping' => 1]))->toArray();
            } catch (Throwable $e) {
                $cancelError = $e;
            }
        });

        Assert::true(mongodb_wait_until(function () use (&$handshakeReceived) {
            return $handshakeReceived;
        }));
        Coroutine::sleep(0.02);
        Assert::true(Coroutine::cancel($cidA));
        Assert::true(mongodb_wait_until(fn() => !Coroutine::exists($cidA)));
        Assert::true($cancelError instanceof MongoException);

        // Now trigger a genuine connection drop on client B. It must be reported as a
        // ConnectionException, not falsely swallowed as a cancellation.
        $dropError = null;
        try {
            $clientB->executeCommand('admin', new Command(['dropConnection' => 1]))->toArray();
        } catch (Throwable $e) {
            $dropError = $e;
        }
        Assert::true($dropError instanceof ConnectionException, 'unexpected error: ' . ($dropError ? get_class($dropError) . ': ' . $dropError->getMessage() : 'none'));
        Assert::false(str_contains($dropError->getMessage(), 'cancelled'));
    } finally {
        $release->push(true);
        $stalling->close();
        $server->stop();
    }
});
echo "Done\n";
?>
--EXPECT--
Done
