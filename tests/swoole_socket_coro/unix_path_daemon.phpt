--TEST--
swoole_socket_coro: daemonization preserves UNIX path ownership without passing it to workers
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

$path = '/tmp/swoole-daemon-' . getmypid();
[$reader, $writer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
$process = new Process(static function () use ($path, $writer) {
    $before = new Socket(AF_UNIX, SOCK_STREAM, 0);
    Assert::true($before->bind($path));
    Assert::true($before->listen());
    Assert::true(Process::daemon(true, true));

    $after = new Socket(AF_UNIX, SOCK_DGRAM, 0);
    Assert::true($after->bind($path . '.dgram'));
    Assert::true(Process::daemon(true, true));

    // A worker that daemonizes must retain only its own path.
    $worker = new Process(static function () use ($path, $before, $after, $writer) {
        $local = new Socket(AF_UNIX, SOCK_DGRAM, 0);
        Assert::true($local->bind($path . '.worker'));
        Assert::true(Process::daemon(true, true));
        $before->close();
        $after->close();
        $local->close();
        fwrite($writer, "worker\n");
    }, false, 0);
    $worker->start();
    Process::wait();
    stream_set_timeout($writer, 5);
    Assert::same(fgets($writer), "continue\n");
    $before->close();
    $after->close();
    fwrite($writer, "done\n");
}, false, 0);

$process->start();
fclose($writer);
Process::wait();
stream_set_timeout($reader, 5);
try {
    Assert::same(fgets($reader), "worker\n");
    Assert::true(file_exists($path));
    Assert::true(file_exists($path . '.dgram'));
    Assert::false(file_exists($path . '.worker'));
    fwrite($reader, "continue\n");
    Assert::same(fgets($reader), "done\n");
    clearstatcache();
    Assert::false(file_exists($path));
    Assert::false(file_exists($path . '.dgram'));
} finally {
    fclose($reader);
    @unlink($path);
    @unlink($path . '.dgram');
    @unlink($path . '.worker');
}
echo "DONE\n";
?>
--EXPECT--
DONE
