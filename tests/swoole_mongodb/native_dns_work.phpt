--TEST--
swoole_mongodb: hostname DNS offload via work hook and debug info work under coroutine runtime
--SKIPIF--
<?php require __DIR__ . '/native_skipif.inc'; ?>
--FILE--
<?php
declare(strict_types=1);

use MongoDB\Driver\Command;
use MongoDB\Driver\Manager;
use Swoole\Coroutine;
use Swoole\Runtime;
use function Swoole\Coroutine\run;

require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/FakeMongoServer.inc';
require __DIR__ . '/MongoDBUtil.inc';

Runtime::enableCoroutine(SWOOLE_HOOK_MONGODB);

run(function () {
    $server = new FakeMongoServer();
    $server->delays = ['ping' => 0.05];
    $server->start();
    try {
        // Use a hostname ("localhost") to exercise the runtime work hook (getaddrinfo offload).
        $uri = "mongodb://localhost:{$server->port}/?directConnection=true&serverSelectionTimeoutMS=3000&connectTimeoutMS=3000";
        $manager = new Manager($uri, [], ['disableClientPersistence' => true]);

        $ticks = 0;
        $done = false;
        $ticker = Coroutine::create(function () use (&$ticks, &$done) {
            while (!$done) {
                Coroutine::sleep(0.005);
                $ticks++;
            }
        });

        $reply = $manager->executeCommand('admin', new Command(['ping' => 1]))->toArray();
        $done = true;
        Coroutine::cancel($ticker);

        Assert::eq(count($reply), 1);
        Assert::eq($reply[0]->ok, 1.0);
        Assert::greaterThan($ticks, 0);

        // Exercise wrapped get_debug_info handlers on Manager and Server.
        $servers = $manager->getServers();
        Assert::greaterThan(count($servers), 0);
        ob_start();
        var_dump($manager, $servers[0]);
        $dump = ob_get_clean();
        Assert::true(str_contains($dump, 'MongoDB\Driver\Manager'));
        Assert::true(str_contains($dump, 'MongoDB\Driver\Server'));
    } finally {
        $server->stop();
    }
});
echo "Done\n";
?>
--EXPECT--
Done
