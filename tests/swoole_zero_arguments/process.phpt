--TEST--
swoole_process: zero-argument process and pool methods reject extra arguments before starting workers
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
if (!class_exists(Swoole\Process::class)) die('skip requires Swoole Process');
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use function SwooleTest\checkEmptyDestructor;
use function SwooleTest\rejectExtraArguments;

$process = new Swoole\Process(static function () {});
rejectExtraArguments($process, ['statQueue', 'freeQueue', 'start', 'exportSocket']);
if (method_exists(Swoole\Process::class, 'getAffinity')) {
    rejectExtraArguments(Swoole\Process::class, ['getAffinity']);
}
checkEmptyDestructor($process);

$pool = new Swoole\Process\Pool(1);
rejectExtraArguments($pool, ['start', 'detach', 'stop', 'shutdown']);
checkEmptyDestructor($pool);

echo "DONE\n";
?>
--EXPECT--
DONE
