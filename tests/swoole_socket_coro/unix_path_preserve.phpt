--TEST--
swoole_socket_coro: close preserves pre-existing and replaced Unix socket files
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Socket;

$path = '/tmp/swoole-preserve-' . getmypid() . '.sock';
foreach ([SOCK_STREAM => 'unix', SOCK_DGRAM => 'udg'] as $type => $scheme) {
    $flags = STREAM_SERVER_BIND | ($type === SOCK_STREAM ? STREAM_SERVER_LISTEN : 0);
    $external = stream_socket_server("$scheme://$path", $errno, $error, $flags);
    Assert::true(is_resource($external));
    try {
        $socket = new Socket(AF_UNIX, $type, 0);
        Assert::false($socket->bind($path));
        Assert::true($socket->close());
        clearstatcache(true, $path);
        Assert::true(file_exists($path));

        // Move the external socket over a path that Swoole successfully bound.
        $socket = new Socket(AF_UNIX, $type, 0);
        Assert::true($socket->bind("$path.new"));
        Assert::true(rename($path, "$path.new"));
        Assert::true($socket->close());
        $client = stream_socket_client("$scheme://$path.new", $errno, $error, 1);
        Assert::true(is_resource($client));
        fclose($client);
    } finally {
        fclose($external);
        @unlink($path);
        @unlink("$path.new");
    }
}
Swoole\Event::wait();
echo "DONE\n";
?>
--EXPECT--
DONE
