--TEST--
swoole_client_coro: recvfrom owns binary buffers and safely replaces optional peer outputs
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

class CloseClientOnDestroy
{
    public function __construct(private Swoole\Coroutine\Client $client) {}
    public function __destruct()
    {
        $this->client->close();
    }
}

Swoole\Coroutine\run(function () {
    $server = new Swoole\Coroutine\Socket(AF_INET, SOCK_DGRAM, 0);
    $client = new Swoole\Coroutine\Client(SWOOLE_SOCK_UDP);
    try {
        Assert::true($server->bind('127.0.0.1', 0));
        $sender = $server->getsockname();
        Assert::true($client->connect($sender['address'], $sender['port']));
        Assert::true($client->set(['read_timeout' => 0.01]));
        $receiver = $client->getsockname();
        foreach (["a\0b", '', str_repeat("x\0y", 4096)] as $payload) {
            $server->sendto($receiver['address'], $receiver['port'], $payload);
            $address = ['old address'];
            Assert::same($client->recvfrom(131072, $address), $payload);
            Assert::same($address, $sender['address']);

            $server->sendto($receiver['address'], $receiver['port'], $payload);
            $address = ['old address'];
            $port = ['old port'];
            Assert::same($client->recvfrom(131072, $address, $port), $payload);
            Assert::same($address, $sender['address']);
            Assert::same($port, $sender['port']);
        }
        $address = 'unchanged address';
        $port = 'unchanged port';
        Assert::false($client->recvfrom(131072, $address, $port));
        Assert::same($client->errCode, SOCKET_ETIMEDOUT);
        Assert::same($address, 'unchanged address');
        Assert::same($port, 'unchanged port');

        $server->sendto($receiver['address'], $receiver['port'], 'last');
        $address = new CloseClientOnDestroy($client);
        Assert::same($client->recvfrom(131072, $address, $port), 'last');
        Assert::same($address, $sender['address']);
        Assert::same($port, $sender['port']);
        Assert::false($client->isConnected());
    } finally {
        if ($client->isConnected()) {
            $client->close();
        }
        $server->close();
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
