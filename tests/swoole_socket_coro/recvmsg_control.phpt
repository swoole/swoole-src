--TEST--
swoole_socket_coro: recvmsg returns IPv4 packet information and original destination when enabled
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip('no IPv4 destination information', !defined('IP_PKTINFO') && !defined('IP_RECVDSTADDR'));
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

Coroutine\run(function () {
    $server = new Socket(AF_INET, SOCK_DGRAM);
    $option = defined('IP_PKTINFO') ? IP_PKTINFO : IP_RECVDSTADDR;
    Assert::true($server->setOption(IPPROTO_IP, $option, 1));
    if (defined('IP_RECVORIGDSTADDR')) {
        Assert::true($server->setOption(IPPROTO_IP, IP_RECVORIGDSTADDR, 1));
    }
    Assert::true($server->bind('0.0.0.0', 0));
    $port = $server->getsockname()['port'];
    $client = new Socket(AF_INET, SOCK_DGRAM);
    $msg = ['controllen' => 256];
    $sent = new Coroutine\Channel(1);
    Coroutine::create(function () use ($client, $port, $sent) {
        Coroutine::sleep(0.01);
        Assert::same($client->sendto('127.0.0.1', $port, 'udp'), 3);
        $sent->push(true);
    });
    Assert::same($server->recvmsg($msg, 0, 2), 3);
    // IOCP can complete the receive before the sender resumes.
    Assert::true($sent->pop(2));
    Assert::same($msg['flags'] & MSG_CTRUNC, 0);
    $control = array_column($msg['control'], null, 'type');
    Assert::same($control[$option]['level'], IPPROTO_IP);
    $info = $control[$option]['data'];
    if (defined('IP_PKTINFO')) {
        Assert::same($info['addr'], '127.0.0.1');
        Assert::greaterThan($info['ifindex'], 0);
    } else {
        Assert::same($info, '127.0.0.1');
    }
    if (defined('IP_RECVORIGDSTADDR')) {
        Assert::same($control[IP_ORIGDSTADDR]['data'], ['address' => '127.0.0.1', 'port' => $port]);
    }

    $msg = ['controllen' => 1];
    Assert::same($client->sendto('127.0.0.1', $port, 'udp'), 3);
    Assert::same($server->recvmsg($msg, 0, 2), 3);
    Assert::same($msg['flags'] & MSG_CTRUNC, MSG_CTRUNC);
    Assert::same($msg['control'], []);
});
echo "OK\n";
?>
--EXPECT--
OK
