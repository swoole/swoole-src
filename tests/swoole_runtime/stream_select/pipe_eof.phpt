--TEST--
swoole_runtime/stream_select: a pipe at EOF is readable with any timeout
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Runtime;

use function Swoole\Coroutine\run;

run(function () {
    foreach ([0, SWOOLE_HOOK_ALL] as $hooks) {
        Runtime::setHookFlags($hooks);
        $write = $except = null;

        // popen() opens a pipe, the hooked proc_open() a socket pair
        $closed = popen('exit 0', 'r');
        $open = popen('sleep 2', 'r');
        $read = [$closed];
        Assert::same(stream_select($read, $write, $except, 5), 1);

        foreach ([1, 0] as $seconds) {
            $read = ['open' => $open, 'closed' => $closed];
            Assert::same(stream_select($read, $write, $except, $seconds), 1);
            Assert::same($read, ['closed' => $closed]);
        }

        // an open pipe without data is not ready
        $read = [$open];
        Assert::same(stream_select($read, $write, $except, 0), 0);
        Assert::same($read, []);

        Assert::same(fread($closed, 1), '');
        pclose($closed);
        pclose($open);
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
