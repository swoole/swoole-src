--TEST--
swoole_channel_coro: deferred construction and reentrant cleanup of queued objects
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Channel;

class DeferredChannel extends Channel
{
    public string $label = 'test';

    public function __construct()
    {
    }

    public function init(int $capacity): void
    {
        parent::__construct($capacity);
    }
}

class QueuedItem
{
    public function __construct(private WeakReference $owner)
    {
    }

    public function __destruct()
    {
        echo $this->owner->get()->length(), "\n";
    }
}

Swoole\Coroutine\run(function () {
    $unused = new DeferredChannel();
    unset($unused);
    foreach ([1, 3] as $capacity) {
        $chan = new DeferredChannel();
        $chan->init($capacity);
        $ref = WeakReference::create($chan);
        for ($i = 0; $i < $capacity; ++$i) {
            $chan->push(new QueuedItem($ref));
        }
        echo $chan->label, " ", $chan->length(), "\n";
        unset($chan);
        var_dump($ref->get());
    }
});
?>
--EXPECT--
test 1
0
NULL
test 3
2
1
0
NULL
