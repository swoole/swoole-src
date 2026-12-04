--TEST--
swoole_coroutine: getElapsed
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Co\run(function () {
    var_dump(Co::getElapsed(1000));
    var_dump(Co::getElapsed(-1));
    co::sleep(.001);
    $cid = Co::getCid();
    $before = Co::getElapsed();
    $byCid = Co::getElapsed($cid);
    $after = Co::getElapsed();
    // The millisecond clock can advance between calls, including when the runner is descheduled.
    var_dump($before >= 0 && $before <= $byCid && $byCid <= $after);
});

?>
--EXPECT--
int(-1)
int(-1)
bool(true)
