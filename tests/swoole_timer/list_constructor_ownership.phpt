--TEST--
swoole_timer: list iterator constructor retains its snapshot
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
$timers = [];
try {
    for ($i = 0; $i < 3; $i++) {
        $timers[] = Swoole\Timer::after(60000, function () {});
    }
    $iterator = Swoole\Timer::list();
    $actual = array_values(iterator_to_array($iterator));
    sort($actual);
    sort($timers);
    var_dump($actual === $timers);
} finally {
    foreach ($timers as $id) {
        Swoole\Timer::clear($id);
    }
}
// Clearing the timers must not invalidate the iterator's constructor data.
$actual = array_values(iterator_to_array($iterator));
sort($actual);
var_dump($actual === $timers);
Swoole\Event::wait();
?>
--EXPECT--
bool(true)
bool(true)
