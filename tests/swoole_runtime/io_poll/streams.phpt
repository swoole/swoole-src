--TEST--
swoole_runtime/io_poll: wait for stream readiness without blocking other coroutines
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_php_version_lower_than('8.6');
skip('requires Unix socket pairs', PHP_OS_FAMILY === 'Windows');
?>
--FILE--
<?php
require __DIR__ . '/../../include/Assert.php';

use Io\Poll\Context;
use Io\Poll\Event;
use Swoole\Coroutine;
use Swoole\Runtime;
use SwooleTest\Assert;
use Time\Duration;

function wait_for_hello($stream, $writer, string $data): void
{
    $context = new Context();
    $watcher = $context->add(new StreamPollHandle($stream), [Event::Read]);
    // This can only write while wait() has suspended the current coroutine.
    go(function () use ($writer, $data) {
        Coroutine::sleep(0.001);
        fwrite($writer, $data);
    });
    Assert::same($context->wait(Duration::fromSeconds(5)), [$watcher]);
    Assert::true($watcher->hasTriggered(Event::Read));
    // The data is still unread, so the next wait returns at once.
    Assert::same($context->wait(), [$watcher]);
    Assert::same(fread($stream, 5), 'hello');
}

Runtime::enableCoroutine();
Coroutine\run(function () {
    [$stream, $peer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
    wait_for_hello($stream, $peer, 'hello');

    // Without SWOOLE_HOOK_PROC the pipes are plain stdio streams instead of sockets.
    foreach ([SWOOLE_HOOK_ALL, SWOOLE_HOOK_STREAM_FUNCTION | SWOOLE_HOOK_STDIO] as $flags) {
        Runtime::enableCoroutine($flags);
        $process = proc_open(['sh', '-c', 'read line; printf hello'], [['pipe', 'r'], ['pipe', 'w']], $pipes);
        wait_for_hello($pipes[1], $pipes[0], "\n");
        fclose($pipes[0]);
        fclose($pipes[1]);
        proc_close($process);
    }
});

echo "DONE\n";
?>
--EXPECT--
DONE
