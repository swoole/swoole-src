--TEST--
swoole_timer: a timer that expires during a callback runs before a later deadline
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Event;
use Swoole\Timer;

$rounds = [];
Timer::after(1, function () use (&$rounds) {
    $record = function () use (&$rounds) {
        $rounds[] = Timer::stats()['round'];
    };
    Timer::after(200, $record);
    usleep(250000);
    // Waiting another 200 ms for the expired timer would dispatch both in the same round.
    Timer::after(150, $record);
});
Event::wait();
Assert::same(count($rounds), 2);
Assert::true($rounds[0] < $rounds[1]);
echo "DONE\n";
?>
--EXPECT--
DONE
