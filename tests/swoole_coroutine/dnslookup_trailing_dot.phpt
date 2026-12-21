--TEST--
swoole_coroutine: the socket DNS resolver encodes a trailing root dot only once
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
ob_start();
(new ReflectionExtension('swoole'))->info();
if (strpos(ob_get_clean(), 'c-ares') !== false) {
    exit('skip requires the built-in socket DNS resolver');
}
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Socket;
use Swoole\Coroutine\System;

Coroutine\run(function () {
    $server = new Socket(AF_INET, SOCK_DGRAM, 0);
    Assert::true($server->bind('127.0.0.1', 0));
    Coroutine::set(['dns_server' => '127.0.0.1:' . $server->getsockname()['port']]);

    // The longest name has 253 textual bytes before the optional root dot.
    $longest = str_repeat(str_repeat('a', 63) . '.', 3) . str_repeat('b', 61);
    foreach (['example.test', $longest] as $domain) {
        $question = '';
        foreach (explode('.', $domain) as $label) {
            $question .= chr(strlen($label)) . $label;
        }
        $question .= "\0" . pack('nn', 1, 1);
        go(function () use ($server, $question) {
            for ($i = 0; $i < 2; $i++) {
                $query = $server->recvfrom($peer, 1);
                if ($query === false) {
                    return;
                }
                Assert::same(substr($query, 12), $question);
                $header = substr($query, 0, 2) . pack('nnnnn', 0x8180, 1, 1, 0, 0);
                $answer = pack('nnnNn', 0xc00c, 1, 1, 60, 4) . inet_pton('192.0.2.1');
                $server->sendto($peer['address'], $peer['port'], $header . $question . $answer);
            }
        });
        foreach ([$domain, $domain . '.'] as $name) {
            if (!Assert::same(System::dnsLookup($name, 1), '192.0.2.1')) {
                return;
            }
        }
    }
});
?>
--EXPECT--
