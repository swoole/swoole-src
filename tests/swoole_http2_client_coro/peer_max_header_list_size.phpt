--TEST--
swoole_http2_client_coro: the peer header list limit is unlimited until the peer advertises one
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Server;
use Swoole\Coroutine\Server\Connection;

function http2_frame(int $type, int $flags, int $streamId, string $payload = ''): string
{
    return substr(pack('N', strlen($payload)), 1)
        . chr($type)
        . chr($flags)
        . pack('N', $streamId & 0x7fffffff)
        . $payload;
}

// SETTINGS payload sent by the peer => limit the client must report for it
$cases = [
    ['', 0xFFFFFFFF],
    [pack('nN', 6, 4096), 4096],
];

$pm = new ProcessManager;

$pm->parentFunc = function () use ($pm, $cases) {
    Swoole\Coroutine\run(function () use ($pm, $cases) {
        foreach ($cases as [, $expected]) {
            $client = new Swoole\Coroutine\Http2\Client('127.0.0.1', $pm->getFreePort());
            Assert::true($client->connect());
            Assert::false($client->recv(0.2));
            // the local default limit is not the peer's
            Assert::same($client->stats('local_settings')['max_header_list_size'], 65536);
            Assert::same($client->stats('remote_settings')['max_header_list_size'], $expected);
            $client->close();
        }
    });

    $pm->kill();
    echo "DONE\n";
};

$pm->childFunc = function () use ($pm, $cases) {
    Swoole\Coroutine\run(function () use ($pm, $cases) {
        $server = new Server('127.0.0.1', $pm->getFreePort(), false);
        $next = 0;
        $server->handle(function (Connection $connection) use ($cases, &$next) {
            $settings = http2_frame(SWOOLE_HTTP2_TYPE_SETTINGS, 0, 0, $cases[$next++][0]);
            Assert::same($connection->send($settings), strlen($settings));
            while ($connection->recv(1)) {
            }
            $connection->close();
        });

        $pm->wakeup();
        $server->start();
    });
};

$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
