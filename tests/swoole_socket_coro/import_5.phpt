--TEST--
swoole_socket_coro: an imported socket can wait independently of the stream immediately after connect
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\Socket;
use Swoole\Event;
use SwooleTest\Assert;

Assert::setThrowException(true);
Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0) && $listener->listen());
    $stream = stream_socket_client('tcp://127.0.0.1:' . $listener->getsockname()['port']);
    $socket = socket_import_stream($stream);
    Assert::isInstanceOf($socket, Socket::class);
    $peer = $listener->accept(2);
    Assert::same(socket_write($socket, 'ping'), 4);
    Assert::same($peer->recvAll(4, 2), 'ping');

    // Force socket_read() to wait while the stream's readiness callback is still on the stack.
    Event::defer(fn () => $peer->send('a'));
    Assert::same(socket_read($socket, 1), 'a');

    // A timeout on the duplicate must leave the stream's pending read registered.
    $result = new Channel(1);
    Coroutine::create(fn () => $result->push(fread($stream, 1)));
    Assert::false($socket->recv(1, 0.01));
    Assert::same($socket->errCode, SOCKET_ETIMEDOUT);
    Assert::same($peer->send('b'), 1);
    Assert::same($result->pop(2), 'b');

    fclose($stream);
    Event::defer(fn () => $peer->send('c'));
    Assert::same(socket_read($socket, 1), 'c');
    $peer->close();
    Assert::same(socket_read($socket, 1), '');
    socket_close($socket);
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
