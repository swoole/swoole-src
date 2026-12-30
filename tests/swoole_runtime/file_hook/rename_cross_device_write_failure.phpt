--TEST--
swoole_runtime/file_hook: cross-device rename preserves the source and umask after a partial write
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_win();
skip_if_function_not_exist('posix_setrlimit');
skip_if_constant_not_defined('POSIX_RLIMIT_FSIZE');
skip_if_constant_not_defined('SIGXFSZ');
skip('two writable mounts are required', !is_writable('/dev/shm') || !is_writable('/tmp')
    || stat('/dev/shm')['dev'] === stat('/tmp')['dev']);
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

$name = 'swoole-rename-write-' . bin2hex(random_bytes(8));
$src = "/dev/shm/{$name}";
$dst = "/tmp/{$name}";
// A retry at a stale file offset must not overwrite the first block unnoticed.
$data = str_repeat('A', 4096) . str_repeat('B', 4096) . str_repeat('C', 4096) . str_repeat('D', 4096);
$originalUmask = umask(0022);
try {
    Assert::same(file_put_contents($src, $data), strlen($data));
    Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_FILE);
    Co\run(function () use ($src, $dst, $data): void {
        // Limit the destination to one quarter of the source without filling the filesystem.
        Assert::true(Swoole\Process::signal(SIGXFSZ, SIG_IGN));
        $limits = posix_getrlimit();
        $soft = $limits['soft filesize'] === 'unlimited' ? POSIX_RLIMIT_INFINITY : $limits['soft filesize'];
        $hard = $limits['hard filesize'] === 'unlimited' ? POSIX_RLIMIT_INFINITY : $limits['hard filesize'];
        try {
            Assert::true(posix_setrlimit(POSIX_RLIMIT_FSIZE, 4096, $hard));
            $result = @rename($src, $dst);
        } finally {
            Assert::true(posix_setrlimit(POSIX_RLIMIT_FSIZE, $soft, $hard));
            Assert::true(Swoole\Process::signal(SIGXFSZ, null));
        }
        Assert::false($result);
        Assert::same(umask(), 0022);
        Assert::same(file_get_contents($src), $data);
        Assert::same(file_get_contents($dst), substr($data, 0, 4096));
        Assert::same(fileperms($dst) & 0777, 0600);
    });
} finally {
    Swoole\Runtime::enableCoroutine(false);
    umask($originalUmask);
    @unlink($src);
    @unlink($dst);
}
echo "DONE\n";
?>
--EXPECT--
DONE
