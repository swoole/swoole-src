--TEST--
swoole_thread: thread and shared container methods reject extra arguments
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_nts();
if (!class_exists(Swoole\Thread::class)) die('skip requires Swoole Thread');
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use Swoole\Thread;
use function SwooleTest\rejectExtraArguments;

if (Thread::getArguments()) {
    return;
}

rejectExtraArguments(Thread::class, [
    'getArguments', 'getId', 'getPriority', 'getNativeId', 'getInfo', 'activeCount', 'yield',
]);
if (method_exists(Thread::class, 'getAffinity')) {
    rejectExtraArguments(Thread::class, ['getAffinity']);
}
$thread = new Thread(__FILE__, 'child');
try {
    rejectExtraArguments($thread, ['isAlive', 'join', 'joinable', 'detach', 'getExitStatus']);
} finally {
    $thread->join();
}

rejectExtraArguments(new Thread\ArrayList(), ['count', 'clean', 'toArray', 'sort']);
rejectExtraArguments(new Thread\Map(), ['count', 'keys', 'values', 'toArray', 'clean', 'sort']);
rejectExtraArguments(new Thread\Queue(), ['__construct', 'count', 'clean']);
rejectExtraArguments(new Thread\Atomic(), ['get']);
rejectExtraArguments(new Thread\Atomic\Long(), ['get']);
rejectExtraArguments(new Thread\Lock(), ['unlock']);
rejectExtraArguments(new Thread\Barrier(2), ['wait']);

echo "DONE\n";
?>
--EXPECT--
DONE
