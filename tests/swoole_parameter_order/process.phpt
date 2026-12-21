--TEST--
swoole: check arguments before process pool state
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
if (!class_exists(Swoole\Process::class)) die('skip requires Swoole Process');
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use Swoole\Process;

rejectTypes(Process::class, ['signal']);
$pool = new Process\Pool(1);
rejectTypes($pool, ['__construct', 'getProcess', 'listen']);
rejectTypes($pool, ['on'], [[], 'strlen']);
rejectTypes($pool, ['sendMessage'], ['data', []]);

echo "DONE\n";
?>
--EXPECT--
DONE
