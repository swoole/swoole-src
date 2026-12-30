--TEST--
swoole_runtime/io_poll: cancellation releases the context for the next wait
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
use Swoole\Coroutine\CanceledException;
use Swoole\Runtime;
use SwooleTest\Assert;
use Time\Duration;

Runtime::enableCoroutine(SWOOLE_HOOK_STREAM_FUNCTION);
Coroutine\run(function () {
    [$stream, $peer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
    $context = new Context();
    $watcher = $context->add(new StreamPollHandle($stream), [Event::Read]);

    foreach ([null, Duration::fromSeconds(5)] as $timeout) {
        foreach ([false, true] as $throw) {
            $exception = null;
            $cid = go(function () use ($context, $timeout, &$exception) {
                try {
                    $context->wait($timeout);
                } catch (Throwable $exception) {
                }
            });
            Assert::true(Coroutine::cancel($cid, $throw));
            Assert::false(Coroutine::exists($cid));
            if ($throw) {
                Assert::isInstanceOf($exception, CanceledException::class);
            } else {
                Assert::isInstanceOf($exception, FailedPollWaitException::class);
                Assert::same($exception->getCode(), FailedPollWaitException::ERROR_INTERRUPTED);
            }

            go(function () use ($peer) {
                Coroutine::sleep(0.005);
                fwrite($peer, 'x');
            });
            Assert::same($context->wait(Duration::fromSeconds(5)), [$watcher]);
            Assert::same(fread($stream, 1), 'x');
        }
    }
});

// A cancelled empty wait must release the context.
Coroutine\run(function () {
    for ($i = 0; $i < 10; $i++) {
        $context = new Context();
        $cid = go(function () use ($context) {
            try {
                $context->wait();
            } catch (FailedPollWaitException) {
            }
        });
        Assert::true(Coroutine::cancel($cid));
        unset($context);
        Assert::same((new Context())->wait(Duration::fromMilliseconds(1)), []);
    }
});

echo "DONE\n";
?>
--EXPECT--
DONE
