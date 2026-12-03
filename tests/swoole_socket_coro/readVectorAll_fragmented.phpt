--TEST--
swoole_socket_coro: readVectorAll keeps the offset when fragments end on element boundaries
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php

use Swoole\Coroutine;
use Swoole\Coroutine\Socket;

use function Swoole\Coroutine\run;

require __DIR__ . '/../include/bootstrap.php';

run(function () {
    $server = new Socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    $port = get_one_free_port();
    Assert::assert($server->bind('127.0.0.1', $port));
    Assert::assert($server->listen());

    go(function () use ($server) {
        $conn = $server->accept();
        foreach (['abc', 'de', 'fghi'] as $part) {
            $conn->sendAll($part);
            Coroutine::sleep(0.05);
        }
        $conn->close();
    });

    $client = new Socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    Assert::assert($client->connect('127.0.0.1', $port));
    Assert::same($client->readVectorAll([5, 5, 5]), ['abcde', 'fghi']);
});
echo "DONE\n";
?>
--EXPECT--
DONE
