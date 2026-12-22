--TEST--
swoole_socket_coro: recvmsg decodes IPv6 datagram control messages
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_no_ipv6();
skip_if_constant_not_defined('IPV6_PKTINFO');
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

Coroutine\run(function () {
    $server = new Socket(AF_INET6, SOCK_DGRAM);
    $option = defined('IPV6_RECVPKTINFO') ? IPV6_RECVPKTINFO : IPV6_PKTINFO;
    Assert::true($server->setOption(IPPROTO_IPV6, $option, 1));
    Assert::same($server->getOption(IPPROTO_IPV6, $option), 1);
    if (defined('IPV6_RECVORIGDSTADDR')) {
        Assert::true($server->setOption(IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, 1));
    }
    Assert::true($server->bind('::1', 0));
    $client = new Socket(AF_INET6, SOCK_DGRAM);
    $port = $server->getsockname()['port'];
    Assert::same($client->sendto('::1', $port, 'v6'), 2, $client->errMsg);
    $msg = ['controllen' => 256];
    Assert::same($server->recvmsg($msg, 0, 2), 2);
    Assert::same($msg['name']['address'], '::1');
    $control = array_column($msg['control'], null, 'type');
    Assert::same($control[IPV6_PKTINFO]['level'], IPPROTO_IPV6);
    Assert::same($control[IPV6_PKTINFO]['data']['addr'], '::1');
    Assert::greaterThan($control[IPV6_PKTINFO]['data']['ifindex'], 0);
    if (defined('IPV6_RECVORIGDSTADDR')) {
        Assert::same($control[IPV6_ORIGDSTADDR]['data'], ['address' => '::1', 'port' => $port]);
    }
});
echo "OK\n";
?>
--EXPECT--
OK
