--TEST--
swoole_coroutine: array callable and return value are released when the creator finishes first
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

class Job
{
    public function run(): array
    {
        Swoole\Coroutine::sleep(0.01);
        echo "job done\n";
        return [new stdClass];
    }
}

Swoole\Coroutine\run(function () {
    Swoole\Coroutine::create([new Job(), 'run']);
});
echo "DONE\n";
?>
--EXPECT--
job done
DONE
