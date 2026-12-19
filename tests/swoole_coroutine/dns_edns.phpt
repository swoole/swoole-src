--TEST--
swoole_coroutine: dns_edns controls the OPT record in c-ares queries
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
ob_start();
(new ReflectionExtension('swoole'))->info();
if (strpos(ob_get_clean(), 'c-ares') === false) {
    exit('skip requires c-ares');
}
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Socket;
use Swoole\Coroutine\System;

ob_start();
(new ReflectionExtension('swoole'))->info();
preg_match('/c-ares\s*=>\s*([\d.]+)/', ob_get_clean(), $matches);
$default = version_compare($matches[1], '1.22.0', '>=');

Coroutine\run(function () use ($default) {
    $server = new Socket(AF_INET, SOCK_DGRAM, 0);
    Assert::true($server->bind('127.0.0.1', 0));
    Coroutine::set(['dns_server' => '127.0.0.1:' . $server->getsockname()['port']]);

    foreach (['default' => $default, 'off' => false, 'on' => true] as $mode => $edns) {
        if ($mode !== 'default') {
            Coroutine::set(['dns_edns' => $edns]);
        }
        foreach (['gethostbyname', 'dnsLookup'] as $method) {
            go(function () use ($server, $edns) {
                $query = $server->recvfrom($peer, 2);
                Assert::string($query);
                $end = strpos($query, "\0", 12) + 5;
                Assert::same(substr($query, 10, 2), pack('n', (int) $edns));
                Assert::same(substr($query, $end, 3), $edns ? "\0\0\x29" : '');

                $header = substr($query, 0, 2) . pack('n5', 0x8180, 1, 1, 0, 0);
                $answer = pack('nnnNn', 0xc00c, 1, 1, 60, 4) . inet_pton('192.0.2.10');
                $server->sendto($peer['address'], $peer['port'], $header . substr($query, 12, $end - 12) . $answer);
            });
            $name = "$mode-$method.test.";
            $ip = $method === 'gethostbyname' ? System::gethostbyname($name, AF_INET, 2) : System::dnsLookup($name, 2);
            Assert::same($ip, '192.0.2.10');
        }
    }
});
?>
--EXPECT--
