--TEST--
swoole_runtime: closing a polled stream outside a coroutine must not break a later stream on the same fd
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_function_not_exist('posix_mkfifo');
skip('FIFO semantics are not available on Windows', PHP_OS_FAMILY === 'Windows');
?>
--FILE--
<?php
use function Swoole\Coroutine\run;

$dir = sys_get_temp_dir() . '/swoole_stale_fd_' . getmypid();
mkdir($dir);
$first = "$dir/first";
$second = "$dir/second";
posix_mkfifo($first, 0600);
posix_mkfifo($second, 0600);

$kept = null;
run(function () use (&$kept, $first) {
    // Opened in a coroutine, but still referenced after the coroutine has finished.
    $kept = fopen($first, 'r+');
});
fclose($kept);

run(function () use ($second) {
    // The same descriptor number is reused, it must not be closed by the first stream's leftovers.
    $stream = fopen($second, 'r+');
    var_dump(fwrite($stream, 'hello'));
    var_dump(fread($stream, 5));
    var_dump(fwrite($stream, 'again'));
    var_dump(fread($stream, 5));
    fclose($stream);
});

unlink($first);
unlink($second);
rmdir($dir);
?>
--EXPECT--
int(5)
string(5) "hello"
int(5)
string(5) "again"
