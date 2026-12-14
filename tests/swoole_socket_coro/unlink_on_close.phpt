--TEST--
swoole_socket_coro: UNIX socket path cleanup can be disabled and re-enabled
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;

Co\run(function () {
    $path = '/tmp/swoole-unlink-' . getmypid() . '.sock';
    foreach ([SOCK_STREAM, SOCK_DGRAM] as $type) {
        $socket = new Socket(AF_UNIX, $type, 0);
        Assert::true($socket->setUnlinkOnClose(false));
        Assert::true($socket->bind($path));
        Assert::true($socket->close());
        Assert::true($socket->isClosed());
        Assert::false($socket->setUnlinkOnClose(true));
        Assert::true(unlink($path));

        $socket = new Socket(AF_UNIX, $type, 0);
        Assert::true($socket->bind($path));
        Assert::true($socket->setUnlinkOnClose(false));
        Assert::true($socket->setUnlinkOnClose(true));
        Assert::true($socket->close());
        clearstatcache(true, $path);
        Assert::false(file_exists($path));
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
