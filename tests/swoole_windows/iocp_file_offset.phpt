--TEST--
swoole_windows: IOCP reads keep the full offset and only writes use append mode
--SKIPIF--
<?php
if (PHP_OS_FAMILY !== 'Windows' || PHP_INT_SIZE < 8) {
    die('skip requires 64-bit Windows');
}
?>
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Runtime;
use SwooleTest\Assert;

use function Swoole\Coroutine\run;

$path = tempnam(sys_get_temp_dir(), 'iocp');
try {
    file_put_contents($path, 'abcdef');
    Runtime::enableCoroutine(SWOOLE_HOOK_FILE);
    run(static function () use ($path) {
        $fp = fopen($path, 'a+b');
        try {
            // A truncated OVERLAPPED offset would read 'b' instead of reaching EOF.
            $offset = (1 << 32) + 1;
            Assert::same(fseek($fp, $offset), 0);
            Assert::same(fread($fp, 1), '');
            Assert::true(feof($fp));
            Assert::same(ftell($fp), $offset);

            Assert::same(fseek($fp, 1), 0);
            Assert::same(fread($fp, 2), 'bc');
            Assert::same(fseek($fp, 0), 0);
            Assert::same(fwrite($fp, 'gh'), 2);
            Assert::same(fwrite($fp, 'ij'), 2);
        } finally {
            fclose($fp);
        }
        Assert::same(file_get_contents($path), 'abcdefghij');
        Assert::same(Coroutine::stats()['iocp_blocking_task_num'], 0);
    });
} finally {
    Runtime::enableCoroutine(false);
    unlink($path);
}
echo "DONE\n";
?>
--EXPECT--
DONE
