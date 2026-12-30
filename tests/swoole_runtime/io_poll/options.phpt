--TEST--
swoole_runtime/io_poll: reject unsupported options atomically and restore native contexts
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_php_version_lower_than('8.6');
?>
--FILE--
<?php
require __DIR__ . '/../../include/Assert.php';

use Io\Poll\{Backend, Context, Event, PollException};
use Swoole\Runtime;
use SwooleTest\Assert;

function unsupported(Closure $call, string $option): void
{
    try {
        $call();
        Assert::assert(false, "$option was accepted");
    } catch (PollException $e) {
        foreach ([$option, 'Remove', 'SWOOLE_HOOK_STREAM_FUNCTION', 'Swoole extension'] as $text) {
            Assert::true(str_contains($e->getMessage(), $text));
        }
    }
}

Runtime::enableCoroutine(SWOOLE_HOOK_STREAM_FUNCTION);
foreach (Backend::cases() as $backend) {
    if ($backend !== Backend::Auto) {
        unsupported(fn() => new Context($backend), 'Backend::' . $backend->name);
    }
}
$ctx = new Context(Backend::Auto);
$stream = stream_socket_server('tcp://127.0.0.1:0');
$handle = new StreamPollHandle($stream);
$edge = [Event::Read, Event::EdgeTriggered];
unsupported(fn() => $ctx->add($handle, $edge), 'EdgeTriggered');
$watcher = $ctx->add($handle, [Event::Read], 'old');
unsupported(fn() => $watcher->modify($edge, 'new'), 'EdgeTriggered');
unsupported(fn() => $watcher->modifyEvents($edge), 'EdgeTriggered');
Assert::same($watcher->getData(), 'old');
Assert::same($watcher->getWatchedEvents(), [Event::Read]);
Assert::true($watcher->isActive());

Runtime::enableCoroutine(0);
$backend = Backend::getAvailableBackends()[0];
$native = new Context($backend);
Assert::same($native->getBackend(), $backend);
$nativeWatcher = $native->add($handle, [Event::Read]);
Runtime::enableCoroutine(SWOOLE_HOOK_STREAM_FUNCTION);
$nativeWatcher->remove();
$watcher->remove();
Assert::false($nativeWatcher->isActive());
Assert::false($watcher->isActive());
echo "DONE\n";
?>
--EXPECT--
DONE
