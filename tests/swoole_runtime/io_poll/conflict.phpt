--TEST--
swoole_runtime/io_poll: only one coroutine can wait on a context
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
use Io\Poll\FailedPollWaitException;
use Swoole\Coroutine;
use Swoole\Runtime;
use SwooleTest\Assert;
use Time\Duration;

Runtime::enableCoroutine(SWOOLE_HOOK_STREAM_FUNCTION);
Coroutine\run(function () {
    [$stream, $peer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
    $context = new Context();
    $watcher = $context->add(new StreamPollHandle($stream), [Event::Read]);
    $ready = null;
    go(function () use ($context, &$ready) {
        $ready = $context->wait(Duration::fromSeconds(5));
    });

    try {
        $context->wait(Duration::fromSeconds(5));
        Assert::assert(false, 'never here');
    } catch (FailedPollWaitException $exception) {
        Assert::same($exception->getCode(), FailedPollWaitException::ERROR_EXISTS);
    }
    Assert::null($ready);

    // The first wait is still active, and an immediate check never needs the reactor.
    fwrite($peer, 'x');
    Assert::same($context->wait(Duration::fromSeconds(0)), [$watcher]);
    Coroutine::sleep(0.01);
    Assert::same($ready, [$watcher]);
});

echo "DONE\n";
?>
--EXPECT--
DONE
