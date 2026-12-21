--TEST--
swoole: validate timer IDs before checking timer availability
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use Swoole\Timer;
use SwooleTest\Assert;

Assert::false(Timer::stats()['initialized']);
rejectTypes(Timer::class, ['exists', 'info', 'clear']);
Assert::false(Timer::stats()['initialized']);

echo "DONE\n";
?>
--EXPECT--
DONE
