--TEST--
swoole_socket_coro: only the process that bound a UNIX socket removes its path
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

$path = '/tmp/swoole-owner-' . getmypid() . '.sock';
foreach ([SOCK_STREAM, SOCK_DGRAM] as $type) {
    $server = new Socket(AF_UNIX, $type, 0);
    Assert::true($server->bind($path));
    if ($type === SOCK_STREAM) {
        Assert::true($server->listen());
    }

    foreach ([true, false] as $explicitClose) {
        $child = new Process(static function () use ($server, $explicitClose) {
            if ($explicitClose) {
                Assert::true($server->close());
            }
        }, false, 0, true);
        $pid = $child->start();
        $result = Process::wait();
        Assert::same($result['pid'], $pid);
        Assert::same($result['code'], 0);
        Assert::same($result['signal'], 0);

        // A fresh connection must still be able to resolve the parent's pathname.
        $scheme = $type === SOCK_STREAM ? 'unix' : 'udg';
        $client = stream_socket_client("$scheme://$path", $errno, $error, 1);
        Assert::true(is_resource($client));
        fclose($client);
    }

    Assert::true($server->close());
    clearstatcache(true, $path);
    Assert::false(file_exists($path));
}
Swoole\Event::wait();
echo "DONE\n";
?>
--EXPECT--
DONE
