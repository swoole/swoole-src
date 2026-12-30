--TEST--
swoole_runtime/io_poll: keep waiting when another coroutine consumed the data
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
    [$stream, $peer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
    stream_set_blocking($stream, false);

    // One write wakes both contexts, but only the first coroutine finds the data.
    $wait = function (Duration $timeout) use ($stream): array {
        $result = [];
        for ($i = 0; $i < 2; $i++) {
            go(function () use ($stream, $timeout, &$result) {
                $context = new Context();
                $context->add(new StreamPollHandle($stream), [Event::Read]);
                $result[] = $context->wait($timeout) ? fread($stream, 1) : null;
            });
        }
        return [&$result];
    };

    $result = $wait(Duration::fromSeconds(5));
    fwrite($peer, 'a');
    Coroutine::sleep(0.02);
    Assert::same($result[0], ['a']);
    fwrite($peer, 'b');
    Coroutine::sleep(0.02);
    Assert::same($result[0], ['a', 'b']);

    $result = $wait(Duration::fromMilliseconds(50));
    fwrite($peer, 'c');
    Coroutine::sleep(0.1);
    Assert::same($result[0], ['c', null]);
});

echo "DONE\n";
?>
--EXPECT--
DONE
