--TEST--
swoole_runtime/file_hook: cross-device rename preserves process umask
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_win();
skip_if_function_not_exist('posix_mkfifo');

$byDev = [];
foreach (['/dev/shm', sys_get_temp_dir(), '/tmp', '/var/tmp'] as $dir) {
    if (is_dir($dir) && is_writable($dir) && ($stat = @stat($dir)) !== false) {
        $byDev[$stat['dev']] ??= $dir;
    }
}
skip('two writable directories on different mounts are required', count($byDev) < 2);
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

function findCrossMountRoots(): array
{
    $byDev = [];
    foreach (['/dev/shm', sys_get_temp_dir(), '/tmp', '/var/tmp'] as $dir) {
        if (is_dir($dir) && is_writable($dir) && ($stat = @stat($dir)) !== false) {
            $byDev[$stat['dev']] ??= $dir;
        }
    }
    if (count($byDev) < 2) {
        throw new RuntimeException('Expected two writable directories on different mounts.');
    }
    return array_slice(array_values($byDev), 0, 2);
}

function removeTree(string $path): void
{
    if (is_link($path) || is_file($path) || file_exists($path) && !is_dir($path)) {
        @unlink($path);
        return;
    }
    if (!is_dir($path)) {
        return;
    }
    foreach (scandir($path) ?: [] as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }
        removeTree($path . '/' . $entry);
    }
    @rmdir($path);
}

function fileMode(string $path): int
{
    clearstatcache(true, $path);
    $stat = stat($path);
    if ($stat === false) {
        throw new RuntimeException("stat() failed for {$path}");
    }
    return $stat['mode'] & 0777;
}

function waitForFile(string $path, bool &$done, float $timeout = 5.0): bool
{
    $deadline = microtime(true) + $timeout;
    while (!$done && microtime(true) < $deadline) {
        clearstatcache(true, $path);
        if (is_file($path)) {
            return !$done;
        }
        Co::sleep(0.001);
    }
    return false;
}

[$srcRoot, $dstRoot] = findCrossMountRoots();
$suffix = bin2hex(random_bytes(8));
$srcDir = "{$srcRoot}/swoole-rename-umask-src-{$suffix}";
$dstDir = "{$dstRoot}/swoole-rename-umask-dst-{$suffix}";
$originalUmask = umask(0022);

try {
    Assert::true(mkdir($srcDir, 0755));
    Assert::true(mkdir($dstDir, 0755));
    Assert::notEq(stat($srcDir)['dev'], stat($dstDir)['dev']);

    Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_FILE);

    Co\run(function () use ($srcDir, $dstDir): void {
        // 1. Deterministic overlapping cross-device moves via FIFOs:
        //    A enters EXDEV first, B enters EXDEV while A is blocked, A finishes first, B finishes last.
        $fifoA = "{$srcDir}/fifo-a";
        $fifoB = "{$srcDir}/fifo-b";
        $dstA = "{$dstDir}/fifo-a.out";
        $dstB = "{$dstDir}/fifo-b.out";
        $midDir = "{$dstDir}/mid-dir";
        $midFile = "{$dstDir}/mid-file";
        $postDir = "{$dstDir}/post-dir";

        Assert::true(posix_mkfifo($fifoA, 0644));
        Assert::true(chmod($fifoA, 0644));
        Assert::true(posix_mkfifo($fifoB, 0640));
        Assert::true(chmod($fifoB, 0640));

        $writerA = null;
        $writerB = null;
        $cidA = null;
        $cidB = null;
        try {
            $writerA = fopen($fifoA, 'r+b');
            $writerB = fopen($fifoB, 'r+b');
            Assert::true(is_resource($writerA));
            Assert::true(is_resource($writerB));

            $aDone = false;
            $bDone = false;
            $retA = false;
            $retB = false;

            $cidA = go(function () use ($fifoA, $dstA, &$retA, &$aDone): void {
                $retA = rename($fifoA, $dstA);
                $aDone = true;
            });
            Assert::true(waitForFile($dstA, $aDone));

            $cidB = go(function () use ($fifoB, $dstB, &$retB, &$bDone): void {
                $retB = rename($fifoB, $dstB);
                $bDone = true;
            });
            Assert::true(waitForFile($dstB, $bDone));
            Assert::false($aDone);

            // Both destinations exist while still copying: newly created targets must not grant group/other bits.
            Assert::same(fileMode($dstA) & 0077, 0);
            Assert::same(fileMode($dstB) & 0077, 0);

            // Unrelated creation while both moves are suspended must still observe process umask 022.
            Assert::true(mkdir($midDir, 0777));
            Assert::same(fileMode($midDir), 0755);
            Assert::same(file_put_contents($midFile, 'mid'), 3);
            Assert::same(fileMode($midFile), 0644);

            // Neither a user option nor the string wrapper name "0" is the internal rename marker.
            $contextFile = "{$dstDir}/context-file";
            $ctx = stream_context_create(['swoole' => ['create_mode' => 0600]]);
            Assert::true(stream_context_set_option($ctx, '0', 'rename', true));
            Assert::same(file_put_contents($contextFile, 'new', 0, $ctx), 3);
            Assert::same(fileMode($contextFile), 0644);

            // Finish A first while B stays blocked.
            Assert::same(fwrite($writerA, 'payload-a'), 9);
            fclose($writerA);
            $writerA = null;
            Co::join([$cidA]);
            $cidA = null;
            Assert::true($aDone);
            Assert::false($bDone);

            // Finish B last.
            Assert::same(fwrite($writerB, 'payload-b'), 9);
            fclose($writerB);
            $writerB = null;
            Co::join([$cidB]);
            $cidB = null;
            Assert::true($bDone);

            Assert::true($retA);
            Assert::true($retB);
            Assert::false(file_exists($fifoA));
            Assert::false(file_exists($fifoB));
            Assert::same(file_get_contents($dstA), 'payload-a');
            Assert::same(file_get_contents($dstB), 'payload-b');
            Assert::same(fileMode($dstA), 0644);
            Assert::same(fileMode($dstB), 0640);
            Assert::same(umask(), 0022);
            Assert::true(mkdir($postDir, 0777));
            Assert::same(fileMode($postDir), 0755);
        } finally {
            if (is_resource($writerA)) {
                fclose($writerA);
            }
            if (is_resource($writerB)) {
                fclose($writerB);
            }
            $pending = array_values(array_filter([$cidA, $cidB]));
            if ($pending) {
                Co::join($pending);
            }
        }

        // 2. Concurrent regular-file cross-device moves preserve contents, modes, removal and umask.
        $regSrcA = "{$srcDir}/reg-a.txt";
        $regDstA = "{$dstDir}/reg-a.txt";
        $regSrcB = "{$srcDir}/reg-b.txt";
        $regDstB = "{$dstDir}/reg-b.txt";
        $dataA = str_repeat('A', 65536);
        $dataB = str_repeat('B', 262144);
        file_put_contents($regSrcA, $dataA);
        chmod($regSrcA, 0644);
        file_put_contents($regSrcB, $dataB);
        chmod($regSrcB, 0640);

        $regRetA = false;
        $regRetB = false;
        $regCidA = go(function () use ($regSrcA, $regDstA, &$regRetA): void {
            $regRetA = rename($regSrcA, $regDstA);
        });
        $regCidB = go(function () use ($regSrcB, $regDstB, &$regRetB): void {
            $regRetB = rename($regSrcB, $regDstB);
        });
        Co::join([$regCidA, $regCidB]);

        Assert::true($regRetA);
        Assert::true($regRetB);
        Assert::false(file_exists($regSrcA));
        Assert::false(file_exists($regSrcB));
        Assert::same(file_get_contents($regDstA), $dataA);
        Assert::same(file_get_contents($regDstB), $dataB);
        Assert::same(fileMode($regDstA), 0644);
        Assert::same(fileMode($regDstB), 0640);
        Assert::same(umask(), 0022);

        // 3. Overwriting an existing destination across mounts preserves new content, mode and umask.
        $srcOverwrite = "{$srcDir}/overwrite.txt";
        $dstOverwrite = "{$dstDir}/overwrite.txt";
        file_put_contents($dstOverwrite, 'old');
        chmod($dstOverwrite, 0644);
        file_put_contents($srcOverwrite, 'new-content');
        chmod($srcOverwrite, 0640);

        Assert::true(rename($srcOverwrite, $dstOverwrite));
        Assert::false(file_exists($srcOverwrite));
        Assert::same(file_get_contents($dstOverwrite), 'new-content');
        Assert::same(fileMode($dstOverwrite), 0640);
        Assert::same(umask(), 0022);

        // 4. Cross-mount destination symlink pointing to source must fail without truncating source.
        if (function_exists('symlink')) {
            $srcTarget = "{$srcDir}/symlink-source.txt";
            $dstLink = "{$dstDir}/symlink-to-source.txt";
            file_put_contents($srcTarget, 'keep-me-intact');
            chmod($srcTarget, 0644);
            Assert::true(symlink($srcTarget, $dstLink));

            Assert::false(@rename($srcTarget, $dstLink));
            Assert::true(file_exists($srcTarget));
            Assert::same(file_get_contents($srcTarget), 'keep-me-intact');
            Assert::same(umask(), 0022);
        }

        // 5. Copy failures preserve the source file and leave process umask unchanged.
        $srcFail = "{$srcDir}/keep-on-error.txt";
        file_put_contents($srcFail, 'still-here');
        chmod($srcFail, 0640);
        $dstExistingDir = "{$dstDir}/existing-dir";
        Assert::true(mkdir($dstExistingDir, 0755));

        Assert::false(@rename($srcFail, $dstExistingDir));
        Assert::true(file_exists($srcFail));
        Assert::same(file_get_contents($srcFail), 'still-here');
        Assert::same(umask(), 0022);

        Assert::false(@rename($srcFail, "{$dstDir}/missing-parent/file.txt"));
        Assert::true(file_exists($srcFail));
        Assert::same(file_get_contents($srcFail), 'still-here');
        Assert::same(umask(), 0022);

        $srcSubDir = "{$srcDir}/src-subdir";
        Assert::true(mkdir($srcSubDir, 0755));
        Assert::false(@rename($srcSubDir, "{$dstDir}/moved-subdir"));
        Assert::true(is_dir($srcSubDir));
        Assert::same(umask(), 0022);

        // 6. Same-mount hooked rename control.
        $sameSrc = "{$srcDir}/same-src.txt";
        $sameDst = "{$srcDir}/same-dst.txt";
        file_put_contents($sameSrc, 'same-mount');
        chmod($sameSrc, 0640);
        Assert::true(rename($sameSrc, $sameDst));
        Assert::false(file_exists($sameSrc));
        Assert::same(file_get_contents($sameDst), 'same-mount');
        Assert::same(fileMode($sameDst), 0640);
        Assert::same(umask(), 0022);
    });

    // 7. Unhooked cross-device rename control.
    Swoole\Runtime::enableCoroutine(false);
    $unhookedSrc = "{$srcDir}/unhooked.txt";
    $unhookedDst = "{$dstDir}/unhooked.txt";
    file_put_contents($unhookedSrc, 'unhooked-data');
    chmod($unhookedSrc, 0640);
    Assert::true(rename($unhookedSrc, $unhookedDst));
    Assert::false(file_exists($unhookedSrc));
    Assert::same(file_get_contents($unhookedDst), 'unhooked-data');
    Assert::same(fileMode($unhookedDst), 0640);
    Assert::same(umask(), 0022);

    echo "DONE\n";
} finally {
    Swoole\Runtime::enableCoroutine(false);
    umask($originalUmask);
    removeTree($srcDir);
    removeTree($dstDir);
}
?>
--EXPECT--
DONE
