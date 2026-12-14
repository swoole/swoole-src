--TEST--
swoole_socket_coro: a child can close an inherited UNIX listener without unlinking the parent's path
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;
use Swoole\Process;

$path = '/tmp/swoole-unlink-fork-' . getmypid() . '.sock';
$server = new Socket(AF_UNIX, SOCK_STREAM, 0);
Assert::true($server->bind($path));
Assert::true($server->listen());

foreach ([true, false] as $explicitClose) {
    $child = new Process(static function () use ($server, $explicitClose) {
        Assert::true($server->setUnlinkOnClose(false));
        if ($explicitClose) {
            Assert::true($server->close());
        }
    }, false, 0, true);

    $pid = $child->start();
    $result = Process::wait();
    Assert::same($result['pid'], $pid);
    Assert::same($result['code'], 0);
    Assert::same($result['signal'], 0);

    // A new connection must still reach the parent after either kind of child exit.
    $client = stream_socket_client('unix://' . $path, $errno, $error, 1);
    $peer = $server->accept(1);
    Assert::isInstanceOf($peer, Socket::class);
    Assert::same($peer->send('OK'), 2);
    Assert::same(fread($client, 2), 'OK');
    $peer->close();
    fclose($client);
}

Assert::true($server->close());
clearstatcache(true, $path);
Assert::false(file_exists($path));
Swoole\Event::wait();
echo "DONE\n";
?>
--EXPECT--
DONE
