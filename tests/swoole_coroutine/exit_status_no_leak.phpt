--TEST--
swoole_coroutine: exit() inside a coroutine does not leak the exit status (PHP < 8.4)
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc';
skip_if_php_version_ge('8.4');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\ExitException;

const ROUNDS = 200;

function exit_with(mixed $status): mixed
{
    $caught = null;
    Coroutine\run(function () use ($status, &$caught) {
        try {
            exit($status);
        } catch (ExitException $e) {
            $caught = $e->getStatus();
        }
    });
    return $caught;
}

// Non-interned values: a string built at runtime and an array.
$string = str_repeat('exit-', 64) . getmypid();
$array = ['code' => 7, 'detail' => str_repeat('x', 256)];
Assert::same(exit_with($string), $string);
Assert::same(exit_with($array), $array);

$before = memory_get_usage();
for ($i = 0; $i < ROUNDS; $i++) {
    exit_with($string);
    exit_with($array);
}
$growth = memory_get_usage() - $before;
// Leaking the duplicated status would keep about strlen($string) bytes per round.
Assert::lessThan($growth, strlen($string) * ROUNDS / 4, "memory grew by {$growth} bytes over " . ROUNDS . " rounds");
echo "DONE\n";
?>
--EXPECT--
DONE
