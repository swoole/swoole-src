--TEST--
swoole_socket_coro: socket timeouts preserve seconds and microseconds beyond 32 bits
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
if (PHP_INT_SIZE < 8) {
    skip('requires 64-bit PHP integers');
}
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

Swoole\Coroutine\run(static function () {
    $socket = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    foreach ([SO_RCVTIMEO, SO_SNDTIMEO] as $option) {
        $timeout = ['sec' => 0, 'usec' => 511];
        Assert::true($socket->setOption(SOL_SOCKET, $option, $timeout));
        Assert::same($socket->getOption(SOL_SOCKET, $option), $timeout);
        foreach ([1, 2147483647, 2147483648, 4294967296] as $seconds) {
            $timeout = ['sec' => $seconds, 'usec' => 250000];
            Assert::true($socket->setOption(SOL_SOCKET, $option, $timeout));
            Assert::same($socket->getOption(SOL_SOCKET, $option), $timeout);
        }
        $timeout = (object) ['sec' => 1, 'usec' => 4295000000];
        Assert::true($socket->setOption(SOL_SOCKET, $option, $timeout));
        Assert::same($socket->getOption(SOL_SOCKET, $option), ['sec' => 4296, 'usec' => 0]);
    }

    $read = ['sec' => 2147483648, 'usec' => 500000];
    $write = ['sec' => -1, 'usec' => 0];
    Assert::true($socket->setOption(SOL_SOCKET, SO_RCVTIMEO, $read));
    Assert::true($socket->setOption(SOL_SOCKET, SO_SNDTIMEO, $write));
    // A zero timeout leaves the current value unchanged.
    Assert::true($socket->setOption(SOL_SOCKET, SO_RCVTIMEO, ['sec' => 0, 'usec' => 0]));
    Assert::same($socket->getOption(SOL_SOCKET, SO_RCVTIMEO), $read);
    Assert::same($socket->getOption(SOL_SOCKET, SO_SNDTIMEO), $write);
    $socket->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
