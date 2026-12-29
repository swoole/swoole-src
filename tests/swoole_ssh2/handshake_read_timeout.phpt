--TEST--
ssh2_connect waits for the configured read timeout when the peer sends no identification
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip('SSH2 support is not enabled', !function_exists('ssh2_connect'));
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Socket;
use SwooleTest\Assert;

Coroutine::set(['socket_read_timeout' => 0.2]);
Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0));
    Assert::true($listener->listen());
    $port = $listener->getsockname()['port'];

    // Leave the connection in the accept queue so the server stays silent.
    $start = hrtime(true);
    $session = @ssh2_connect('127.0.0.1', $port);
    $elapsed = (hrtime(true) - $start) / 1e9;
    Assert::false($session);
    Assert::true($elapsed >= 0.15 && $elapsed < 2);

    $peer = $listener->accept(1);
    Assert::isInstanceOf($peer, Socket::class);
    Assert::same($peer->recv(4, 1), 'SSH-');
    $peer->close();
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
