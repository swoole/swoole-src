--TEST--
swoole_client_coro: peek transfers binary buffers and preserves datagrams, empty reads and timeout errors
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Swoole\Coroutine\run(function () {
    $server = new Swoole\Coroutine\Socket(AF_INET, SOCK_DGRAM, 0);
    $client = new Swoole\Coroutine\Client(SWOOLE_SOCK_UDP);
    try {
        Assert::true($server->bind('127.0.0.1', 0));
        $address = $server->getsockname();
        Assert::true($client->connect($address['address'], $address['port']));
        Assert::true($client->set(['read_timeout' => 0.01]));
        $peer = $client->getsockname();
        foreach (["a\0b", str_repeat("x\0y", 4096), '', 'tail'] as $payload) {
            Assert::same($server->sendto($peer['address'], $peer['port'], $payload), strlen($payload));
            $first = $client->peek(131072);
            $second = $client->peek(131072);
            Assert::same($first, $payload);
            Assert::same($second, $payload);
            Assert::same($client->recv(), $payload);
            Assert::same($first, $payload);
        }
        Assert::false($client->peek(131072));
        Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    } finally {
        $client->close();
        $server->close();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
