--TEST--
swoole_timer: timer IDs that differ only in the upper 32 bits must not match
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip('64-bit integers are required', PHP_INT_SIZE < 8);
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Timer;

$id = Timer::after(1000, static function () {
    Assert::true(false);
});
$otherId = $id + (1 << 32);
Assert::false(Timer::exists($otherId));
Assert::null(Timer::info($otherId));
Assert::false(Timer::clear($otherId));
Assert::true(Timer::exists($id));
Assert::true(Timer::clear($id));
echo "DONE\n";
?>
--EXPECT--
DONE
