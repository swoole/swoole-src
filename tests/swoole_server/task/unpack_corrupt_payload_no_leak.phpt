--TEST--
swoole_server/task: a payload that fails to unserialize does not leak the partial value
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Server\Task;

// The failed unserialize is logged as a warning; only the behaviour is under test here.
Co::set(['log_level' => SWOOLE_LOG_NONE]);

// Nested arrays are fully built before the outer one fails on its final byte; keep it below the 2 KB inline threshold used on macOS.
$data = ['items' => array_fill(0, 6, str_repeat('x', 200)), 'tail' => 'z'];
$packed = Task::pack($data);
Assert::same(Task::unpack($packed), $data);

// Corrupt the last byte of the serialized payload; the header and its length stay valid.
$corrupt = substr($packed, 0, -1) . '!';
Assert::false(@Task::unpack($corrupt));

$rounds = 50;
$before = memory_get_usage();
for ($i = 0; $i < $rounds; $i++) {
    Assert::false(@Task::unpack($corrupt));
}
$growth = memory_get_usage() - $before;
// Leaking even one partial value per call would retain about strlen($packed) bytes each round.
Assert::lessThan($growth, strlen($packed), "memory grew by {$growth} bytes over {$rounds} failed unpacks");

// The package is still decodable when it is intact.
Assert::same(Task::unpack($packed), $data);
echo "DONE\n";
?>
--EXPECT--
DONE
