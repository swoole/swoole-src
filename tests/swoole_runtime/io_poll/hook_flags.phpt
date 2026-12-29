--TEST--
swoole_runtime/io_poll: follow SWOOLE_HOOK_STREAM_FUNCTION and keep other backends native
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_win();
skip_if_php_version_lower_than('8.6');
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Io\Poll\Backend;
use Io\Poll\Context;
use Swoole\Coroutine;
use Swoole\Runtime;
use Time\Duration;

function is_cooperative(Closure $wait): bool
{
    $progress = false;
    go(function () use (&$progress) {
        Coroutine::sleep(0.001);
        $progress = true;
    });
    Assert::same($wait(Duration::fromMilliseconds(20)), []);
    return $progress;
}

$context = new Context();
Assert::same($context->wait(Duration::fromMilliseconds(1)), []);

Runtime::enableCoroutine(SWOOLE_HOOK_STREAM_FUNCTION);
Assert::same($context->wait(Duration::fromMilliseconds(1)), []);
Coroutine\run(function () use ($context) {
    $hooked = $context->wait(...);
    Assert::true(is_cooperative($hooked));
    Assert::false(is_cooperative((new Context(Backend::Poll))->wait(...)));

    // Disabling the hook does not affect a wait that is already suspended.
    $finished = false;
    go(function () use (&$finished) {
        Assert::same((new Context())->wait(Duration::fromMilliseconds(5)), []);
        $finished = true;
    });
    Runtime::enableCoroutine(0);
    Assert::false(is_cooperative($hooked));
    Assert::false(is_cooperative($context->wait(...)));
    Coroutine::sleep(0.02);
    Assert::true($finished);

    Runtime::enableCoroutine(SWOOLE_HOOK_STREAM_FUNCTION);
    Assert::true(is_cooperative($context->wait(...)));
});

echo "DONE\n";
?>
--EXPECT--
DONE
