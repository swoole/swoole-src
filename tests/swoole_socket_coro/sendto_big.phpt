--TEST--
swoole_socket_coro: sendto with Unix datagrams
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
$randomData = '';
$serverPath = tempnam(sys_get_temp_dir(), 'sw-dgram-s-');
$clientPath = tempnam(sys_get_temp_dir(), 'sw-dgram-c-');
unlink($serverPath);
unlink($clientPath);
Co\run(function () use ($serverPath, $clientPath) {
    go(function () use ($serverPath, $clientPath) {
        $socket = new Swoole\Coroutine\Socket(AF_UNIX, SOCK_DGRAM, IPPROTO_IP);
        Assert::true($socket->bind($serverPath, 0));
        $data = $socket->recvfrom($peer);
        if (!$data) {
            return;
        }
        Assert::same($data, 'hello');
        Assert::same($peer['address'], $clientPath);
        Assert::same($peer['port'], 0);
        global $randomData;
        for ($n = 0; $n < MAX_CONCURRENCY * MAX_REQUESTS; $n++) {
            $chunk = get_safe_random(1024);
            $randomData .= $chunk;
            Assert::same($socket->sendto($peer['address'], $peer['port'], $chunk), strlen($chunk));
        }
        // close
        Assert::same($socket->sendto($peer['address'], $peer['port'], ''), 0);
    });
    go(function () use ($serverPath, $clientPath) {
        $socket = new  Swoole\Coroutine\Socket(AF_UNIX, SOCK_DGRAM, IPPROTO_IP);
        Assert::true($socket->bind($clientPath, 0));
        Assert::same($socket->sendto($serverPath, 0, 'hello'), 5);
        $data = '';
        while (true) {
            $tmp = $socket->recvfrom($peer);
            if (empty($tmp)) {
                break;
            }
            $data .= $tmp;
        }
        global $randomData;
        if (Assert::same($data, $randomData)) {
            echo "OK\n";
        }
    });
});
@unlink($serverPath);
@unlink($clientPath);
?>
--EXPECT--
OK
