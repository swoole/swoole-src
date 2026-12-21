--TEST--
swoole_runtime/sockets: socket_recvmsg hook matches native UDP results and suspends the reader
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Runtime;
use SwooleTest\Assert;

foreach ([0, SWOOLE_HOOK_SOCKETS, 0] as $hook) {
    Runtime::enableCoroutine($hook);
    Coroutine\run(function () use ($hook) {
        $server = socket_create(AF_INET, SOCK_DGRAM, 0);
        $client = socket_create(AF_INET, SOCK_DGRAM, 0);
        socket_bind($server, '127.0.0.1', 0);
        socket_bind($client, '127.0.0.1', 0);
        socket_getsockname($server, $addr, $port);
        socket_getsockname($client, $peer, $peerPort);
        socket_set_option($server, SOL_SOCKET, SO_RCVTIMEO, ['sec' => 2, 'usec' => 0]);
        foreach ([true, false] as $wantName) {
            $send = function () use ($client, $addr, $port) {
                Assert::same(socket_sendto($client, 'msg', 3, 0, $addr, $port), 3);
            };
            if ($hook) {
                $sent = new Coroutine\Channel(1);
                Coroutine::create(function () use ($send, $sent) {
                    Coroutine::sleep(0.01);
                    $send();
                    $sent->push(true);
                });
            } else {
                $send();
            }
            $message = ['controllen' => 128, 'buffer_size' => 16];
            if ($wantName) {
                $message['name'] = [];
            }
            Assert::same(socket_recvmsg($server, $message), 3);
            if ($hook) {
                Assert::true($sent->pop(2));
            }
            Assert::same($message['name'], $wantName ? ['family' => AF_INET, 'addr' => $peer, 'port' => $peerPort] : null);
            Assert::same($message['iov'], ['msg']);
            Assert::same($message['control'], []);
            Assert::same($message['flags'], 0);
        }
        socket_close($client);
        socket_close($server);
    });
}
echo "OK\n";
?>
--EXPECT--
OK
