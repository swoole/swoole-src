--TEST--
swoole_socket_coro: imported sockets own independent descriptors and release their stream resources
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

Assert::setThrowException(true);
Coroutine\run(function () {
    $stream = stream_socket_server('tcp://127.0.0.1:0');
    $first = Socket::import($stream);
    $second = Socket::import($stream);
    Assert::notSame($first->fd, $second->fd);
    socket_close($first);
    Assert::true($first->isClosed());
    Assert::true(stream_set_blocking($stream, false));
    Assert::true(fclose($stream));
    Assert::true(socket_set_block($second));
    Assert::same(socket_get_option($second, SOL_SOCKET, SO_TYPE), SOCK_STREAM);
    Assert::true($second->close());

    $stream = stream_socket_server('tcp://127.0.0.1:0');
    $socket = Socket::import($stream);
    unset($socket);
    Assert::true(stream_set_blocking($stream, false));
    $socket = Socket::import($stream);
    unset($stream);
    Assert::same($socket->getOption(SOL_SOCKET, SO_TYPE), SOCK_STREAM);
    $socket->close();

    $before = count(get_resources('Unknown'));
    for ($i = 0; $i < 32; $i++) {
        $stream = stream_socket_server('tcp://127.0.0.1:0');
        $socket = Socket::import($stream);
        Assert::true($socket->close());
        Assert::true(fclose($stream));
        unset($stream, $socket);
    }
    Assert::same(count(get_resources('Unknown')), $before);
});
echo "DONE\n";
?>
--EXPECT--
DONE
