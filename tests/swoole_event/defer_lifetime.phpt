--TEST--
swoole_event: release nested coroutine and event callbacks on completion and discard
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine as Co;
use Swoole\Event;
use SwooleTest\Assert;

swoole_async_set(['enable_coroutine' => true]);
for ($batch = 0; $batch < 2; ++$batch) {
    $refs = [];
    $seen = [];
    for ($i = 0; $i < 1024; ++$i) {
        $value = (object) ['id' => $i];
        $refs[] = WeakReference::create($value);
        Event::defer(static function () use ($value, &$seen) {
            Co::defer(static function () use ($value, &$seen) {
                $seen[] = $value->id;
            });
            if ($value->id === 0) {
                Co::sleep(0.001);
            }
        });
    }
    unset($value);
    Event::wait();
    sort($seen);
    Assert::same($seen, range(0, 1023));
    foreach ($refs as $ref) {
        Assert::null($ref->get());
    }
}

Event::defer(static function () use (&$pending) {
    // PHP 8.6 can cache closures without captures. Track a distinct callback owned by the queue.
    $message = "UNEXPECTED\n";
    $callback = static function () use ($message) { echo $message; };
    $pending = WeakReference::create($callback);
    Event::defer($callback);
    Event::exit();
});
Event::wait();
Assert::null($pending->get());
echo "DONE\n";
?>
--EXPECT--
DONE
