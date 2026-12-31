--TEST--
swoole_runtime/stream_select: regular files and /dev/null are always ready
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_win();
skip_if_darwin(); // poll() does not support /dev/null there
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Runtime;

Coroutine\run(function () {
    foreach ([0, SWOOLE_HOOK_ALL] as $hooks) {
        Runtime::setHookFlags($hooks);
        [$socket, $peer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
        $write = $except = null;

        foreach ([__FILE__, '/dev/null'] as $path) {
            $file = fopen($path, 'r');
            foreach ([0, 5, null] as $seconds) {
                $read = ['file' => $file];
                Assert::same(stream_select($read, $write, $except, $seconds), 1);
                Assert::same($read, ['file' => $file]);
            }
            // still ready at the end of the file
            stream_get_contents($file);
            $read = [$file];
            Assert::same(stream_select($read, $write, $except, 5), 1);

            // an idle socket must not delay the file
            $start = microtime(true);
            $read = ['socket' => $socket, 'file' => $file];
            Assert::same(stream_select($read, $write, $except, 5), 1);
            Assert::same($read, ['file' => $file]);
            Assert::lessThan(microtime(true) - $start, 1);

            // a socket that is ready too is reported in the same call
            fwrite($peer, 'x');
            $read = ['socket' => $socket, 'file' => $file];
            Assert::same(stream_select($read, $write, $except, 5), 2);
            Assert::same($read, ['socket' => $socket, 'file' => $file]);
            Assert::same(fread($socket, 1), 'x');

            // so is a pipe whose writer has gone
            $process = proc_open('exit 0', [1 => ['pipe', 'w']], $pipes);
            $pipe = ['pipe' => $pipes[1]];
            foreach ([[5, $pipe], [5, $pipe + ['file' => $file]], [0, $pipe]] as [$seconds, $streams]) {
                $read = $streams;
                Assert::same(stream_select($read, $write, $except, $seconds), count($streams));
                Assert::same($read, $streams);
            }
            fclose($pipes[1]);
            proc_close($process);
            fclose($file);
        }

        $file = fopen('/dev/null', 'w');
        $read = [$socket];
        $write = [$file];
        Assert::same(stream_select($read, $write, $except, 5), 1);
        Assert::same($read, []);
        Assert::same($write, [$file]);
        fclose($file);
    }

    // a loop over a file does not starve the other coroutines
    $done = false;
    Coroutine::create(function () use (&$done) {
        Coroutine::sleep(0.01);
        $done = true;
    });
    $file = fopen('/dev/null', 'r');
    $deadline = microtime(true) + 5;
    while (!$done && microtime(true) < $deadline) {
        $read = [$file];
        $write = $except = null;
        Assert::same(stream_select($read, $write, $except, 1), 1);
    }
    Assert::true($done);

    // and the call can be cancelled
    $cid = Coroutine::create(function () use ($file) {
        $read = [$file];
        $write = $except = null;
        Assert::same(stream_select($read, $write, $except, 1), 0);
        Assert::same($read, []);
        Assert::true(Coroutine::isCanceled());
    });
    Assert::true(Coroutine::cancel($cid));
});
echo "DONE\n";
?>
--EXPECT--
DONE
