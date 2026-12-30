--TEST--
swoole_runtime/io_poll: a watcher may outlive its context and cycles are collectible
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_php_version_lower_than('8.6');
?>
--FILE--
<?php
require __DIR__ . '/../../include/Assert.php';

use Io\Poll\{Context, Event, HandleAlreadyWatchedException, InactiveWatcherException};
use Swoole\Runtime;
use SwooleTest\Assert;

Runtime::enableCoroutine(SWOOLE_HOOK_STREAM_FUNCTION);
$stream = stream_socket_server('tcp://127.0.0.1:0');
$handle = new StreamPollHandle($stream);
$ctx = new Context();
$watcher = $ctx->add($handle, [Event::Read]);
Assert::throws(fn() => $ctx->add($handle, [Event::Write]), HandleAlreadyWatchedException::class);
unset($ctx);
Assert::false($watcher->isActive());
Assert::throws(fn() => $watcher->remove(), InactiveWatcherException::class);
Assert::same($watcher->getHandle(), $handle);
$ctx = new Context();
$watcher = $ctx->add($handle, [Event::Read]);
$watcher->modifyData([$watcher, $ctx]);
$weak = WeakReference::create($watcher);
unset($ctx, $watcher);
gc_collect_cycles();
Assert::null($weak->get());
echo "DONE\n";
?>
--EXPECT--
DONE
