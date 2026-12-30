--TEST--
swoole_runtime/io_poll: TCP waits yield, observe watcher changes and rearm one-shot events
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_php_version_lower_than('8.6');
?>
--FILE--
<?php
require __DIR__ . '/../../include/Assert.php';

use Io\Poll\{Context, Event, InactiveWatcherException};
use Swoole\Coroutine;
use Swoole\Runtime;
use SwooleTest\Assert;
use Time\Duration;

Coroutine\run(function () {
    foreach ([SWOOLE_HOOK_STREAM_FUNCTION, SWOOLE_HOOK_ALL] as $flags) {
        Runtime::enableCoroutine($flags);
        $listener = stream_socket_server('tcp://127.0.0.1:0');
        $client = stream_socket_client('tcp://' . stream_socket_get_name($listener, false));
        $peer = stream_socket_accept($listener);
        $handle = new StreamPollHandle($client);
        $ctx = new Context();
        $watcher = $ctx->add($handle, [Event::Read, Event::OneShot], 'first');
        $wait = $ctx->wait(...);
        $timeout = Duration::fromSeconds(2);
        $zero = Duration::fromSeconds(0);
        go(function () use ($peer) {
            Coroutine::sleep(0.005);
            fwrite($peer, 'x');
        });
        Assert::same($wait($timeout), [$watcher]);
        Assert::same($watcher->getHandle(), $handle);
        Assert::same($watcher->getTriggeredEvents(), [Event::Read]);
        $watcher->modifyData('second');
        Assert::same($wait($zero), []);
        Assert::true($watcher->isActive());
        $watcher->modify([Event::Read]);
        Assert::same($watcher->getData(), 'second');
        Assert::same($wait($zero), [$watcher]);
        Assert::same(fread($client, 1), 'x');

        go(function () use ($watcher) {
            Coroutine::sleep(0.005);
            $watcher->modify([Event::Write], null);
        });
        Assert::same($wait($timeout), [$watcher]);
        Assert::true($watcher->hasTriggered(Event::Write));
        Assert::null($watcher->getData());
        $watcher->remove();
        Assert::throws(fn() => $watcher->modifyData(1), InactiveWatcherException::class);

        go(function () use ($ctx, $handle, &$added) {
            Coroutine::sleep(0.005);
            $added = $ctx->add($handle, [Event::Write]);
        });
        $ready = $wait($timeout);
        Assert::same($ready, [$added]);
        fclose($client);
        Assert::false($added->isActive());
        $added->remove();
        fclose($peer);
        fclose($listener);
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
