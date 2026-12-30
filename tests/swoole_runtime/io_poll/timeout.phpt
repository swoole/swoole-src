--TEST--
swoole_runtime/io_poll: timeouts and maxEvents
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

Runtime::enableCoroutine(SWOOLE_HOOK_STREAM_FUNCTION);
Coroutine\run(function () {
    $context = new Context();
    foreach (range(0, 1) as $i) {
        [$streams[$i], $peers[$i]] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
        $context->add(new StreamPollHandle($streams[$i]), [Event::Read]);
    }

    $start = microtime(true);
    Assert::same($context->wait(Duration::fromMilliseconds(50)), []);
    Assert::range(microtime(true) - $start, 0.045, 1);
    Assert::same($context->wait(Duration::fromNanoseconds(1)), []);
    Assert::same($context->wait(Duration::fromSeconds(0)), []);
    Assert::throws(function () use ($context) {
        $context->wait(Duration::fromSeconds(1)->negate());
    }, ValueError::class);
    Assert::throws(function () use ($context) {
        $context->wait(maxEvents: 0);
    }, ValueError::class);

    // Both streams are ready after the suspension, but each probe keeps the requested limit.
    foreach ([null, Duration::fromSeconds(5)] as $timeout) {
        go(function () use ($peers) {
            Coroutine::sleep(0.005);
            fwrite($peers[0], "one\ntwo\n");
            fwrite($peers[1], "one\ntwo\n");
        });
        Assert::count($context->wait($timeout, maxEvents: 1), 1);
        Assert::count($context->wait($timeout), 2);
        foreach ($streams as $stream) {
            Assert::same(fgets($stream), "one\n");
        }
        // The second line is in PHP's read buffer.
        Assert::count($context->wait($timeout), 2);
        foreach ($streams as $stream) {
            Assert::same(fgets($stream), "two\n");
        }
    }
});

echo "DONE\n";
?>
--EXPECT--
DONE
