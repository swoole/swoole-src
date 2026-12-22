--TEST--
swoole_runtime/file_hook: protect stream lifetime during pending stdio I/O and stream_copy_to_stream
--SKIPIF--
<?php
require __DIR__ . '/../../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Event;
use Swoole\Runtime;

use function Swoole\Coroutine\run;

function prefill_socket($socket): int
{
    Assert::true(stream_set_blocking($socket, false));
    $chunk = str_repeat('P', 65536);
    $filled = 0;
    for ($i = 0; $i < 1024; ++$i) {
        $written = @fwrite($socket, $chunk);
        if ($written === false || $written === 0) {
            break;
        }
        $filled += $written;
    }
    Assert::greaterThan($filled, 0);
    Assert::true(stream_set_blocking($socket, true));
    return $filled;
}

function wait_for_stream_progress($stream): void
{
    for ($i = 0; $i < 200; ++$i) {
        if (ftell($stream) > 0) {
            return;
        }
        Coroutine::sleep(0.005);
    }
    Assert::greaterThan(ftell($stream), 0);
}

Coroutine::set(['hook_flags' => 0]);

run(function () {
    // 1. Zero runtime hook flags: async.file:// and async.unix:// stay protected from the start.
    Assert::same(Runtime::getHookFlags(), 0);
    $asyncPath = tempnam(sys_get_temp_dir(), 'swoole_async_file_');
    $unixPath = tempnam(sys_get_temp_dir(), 'swoole_async_unix_');
    Assert::string($asyncPath);
    Assert::string($unixPath);
    @unlink($unixPath);
    file_put_contents($asyncPath, str_repeat('Q', 4 * 1024 * 1024));
    try {
        $asyncFile = fopen('async.file://' . $asyncPath, 'r+');
        Assert::resource($asyncFile);
        $server = stream_socket_server('async.unix://' . $unixPath, $errno, $errstr);
        Assert::resource($server);
        $clientDone = new Channel(1);
        Coroutine::create(function () use ($unixPath, $clientDone) {
            $clientDone->push(stream_socket_client('async.unix://' . $unixPath));
        });
        $peer = stream_socket_accept($server);
        $client = $clientDone->pop();
        Assert::resource($peer);
        Assert::resource($client);
        prefill_socket($client);

        $asyncCopyDone = new Channel(1);
        Coroutine::create(function () use ($asyncFile, $client, $asyncCopyDone) {
            $asyncCopyDone->push(@stream_copy_to_stream($asyncFile, $client));
        });
        wait_for_stream_progress($asyncFile);
        Assert::false(@fclose($asyncFile));
        Assert::false(ftruncate($asyncFile, 0));

        fclose($client);
        fclose($peer);
        fclose($server);
        Assert::false($asyncCopyDone->pop());
        Assert::true(fclose($asyncFile));
    } finally {
        @unlink($asyncPath);
        @unlink($unixPath);
    }

    // 2. Fresh socket-only hooks (HOOK_STDIO never enabled): native tmpfile() mapped copy,
    // popen('w') destination pclose() protection, and overlapping copy destinations.
    Runtime::enableCoroutine(SWOOLE_HOOK_UNIX | SWOOLE_HOOK_SLEEP | SWOOLE_HOOK_STREAM_FUNCTION);
    Assert::same(Runtime::getHookFlags(), SWOOLE_HOOK_UNIX | SWOOLE_HOOK_SLEEP | SWOOLE_HOOK_STREAM_FUNCTION);

    // 2a. Native tmpfile() mapped copy must block fclose() and ftruncate() from the start.
    $freshSrc = tmpfile();
    Assert::resource($freshSrc);
    fwrite($freshSrc, str_repeat('N', 4 * 1024 * 1024));
    rewind($freshSrc);
    [$sockWrite, $sockRead] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    prefill_socket($sockWrite);
    $freshCopyDone = new Channel(1);
    Coroutine::create(function () use ($freshSrc, $sockWrite, $freshCopyDone) {
        $freshCopyDone->push(@stream_copy_to_stream($freshSrc, $sockWrite));
    });
    wait_for_stream_progress($freshSrc);
    Assert::false(@fclose($freshSrc));
    Assert::false(ftruncate($freshSrc, 0));
    $unrelated = tmpfile();
    Assert::resource($unrelated);
    Assert::same(stream_get_meta_data($unrelated)['stream_type'], 'STDIO');
    Assert::true(fclose($unrelated));
    fclose($sockWrite);
    fclose($sockRead);
    Assert::false($freshCopyDone->pop());
    Assert::true(fclose($freshSrc));

    // 2b. Native popen('w') destination must block pclose() even when HOOK_STDIO was never enabled.
    $sinkPipe = popen(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg('stream_get_contents(STDIN);'), 'w');
    Assert::resource($sinkPipe);
    [$sockRead, $sockWrite] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    $pipeCopyDone = new Channel(1);
    Coroutine::create(function () use ($sockRead, $sinkPipe, $pipeCopyDone) {
        $pipeCopyDone->push(stream_copy_to_stream($sockRead, $sinkPipe));
    });
    Assert::same(@pclose($sinkPipe), -1);
    fwrite($sockWrite, 'pipe-dest-ok');
    fclose($sockWrite);
    Assert::same($pipeCopyDone->pop(), 12);
    fclose($sockRead);
    Assert::same(pclose($sinkPipe), 0);

    // 2c. Overlapping stream_copy_to_stream() destinations to the same stdio file keep NO_FCLOSE until all finish.
    $destFile = tmpfile();
    Assert::resource($destFile);
    [$s1r, $s1w] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    [$s2r, $s2w] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    $d1Done = new Channel(1);
    $d2Done = new Channel(1);
    Coroutine::create(function () use ($s1r, $destFile, $d1Done) {
        $d1Done->push(stream_copy_to_stream($s1r, $destFile));
    });
    Coroutine::create(function () use ($s2r, $destFile, $d2Done) {
        $d2Done->push(stream_copy_to_stream($s2r, $destFile));
    });
    Assert::false(@fclose($destFile));
    fwrite($s1w, str_repeat('Z', 8192));
    fclose($s1w);
    Assert::same($d1Done->pop(), 8192);
    fclose($s1r);
    // Second copy is still suspended reading $s2r, so $destFile must remain uncloseable.
    Assert::false(@fclose($destFile));
    fwrite($s2w, str_repeat('Z', 8192));
    fclose($s2w);
    Assert::same($d2Done->pop(), 8192);
    fclose($s2r);
    rewind($destFile);
    Assert::same(fread($destFile, 16384), str_repeat('Z', 16384));
    Assert::true(fclose($destFile));

    Runtime::enableCoroutine(SWOOLE_HOOK_FILE | SWOOLE_HOOK_STDIO | SWOOLE_HOOK_SLEEP | SWOOLE_HOOK_STREAM_FUNCTION | SWOOLE_HOOK_UNIX);

    // 3. fclose() during pending fread().
    $fp = tmpfile();
    Assert::resource($fp);
    fwrite($fp, str_repeat('x', 1_000_000));
    rewind($fp);

    $done = new Channel(1);
    Coroutine::create(function () use ($fp, $done) {
        $data = fread($fp, 1_000_000);
        Assert::same(strlen($data), 1_000_000);
        $done->push(true);
    });
    Assert::false(@fclose($fp));
    $done->pop();
    Assert::true(fclose($fp));

    // 4. fclose() during pending fwrite().
    $fp = tmpfile();
    Assert::resource($fp);
    $chunk = str_repeat('y', 1_000_000);
    $done = new Channel(1);
    Coroutine::create(function () use ($fp, $chunk, $done) {
        Assert::same(fwrite($fp, $chunk), strlen($chunk));
        $done->push(true);
    });
    Assert::false(@fclose($fp));
    $done->pop();
    Assert::true(fclose($fp));

    // 5. fclose() during pending blocking flock(), including Event::defer outside a coroutine.
    $lockPath = tempnam(sys_get_temp_dir(), 'swoole_stdio_flock_');
    Assert::string($lockPath);
    try {
        $holder = fopen($lockPath, 'c+');
        $waiter = fopen($lockPath, 'c+');
        Assert::resource($holder);
        Assert::resource($waiter);
        Assert::true(flock($holder, LOCK_EX));

        $lockDone = new Channel(1);
        Coroutine::create(function () use ($waiter, $lockDone) {
            $lockDone->push(flock($waiter, LOCK_EX));
        });
        Assert::false(@fclose($waiter));

        $deferResult = new Channel(1);
        Event::defer(function () use ($waiter, $deferResult) {
            $deferResult->push(@fclose($waiter));
        });
        Assert::false($deferResult->pop());

        Assert::true(flock($holder, LOCK_UN));
        Assert::true($lockDone->pop());
        Assert::true(flock($waiter, LOCK_UN));
        Assert::true(fclose($waiter));
        Assert::true(fclose($holder));
    } finally {
        @unlink($lockPath);
    }

    // 6. file_put_contents($path, $stream, LOCK_EX) protects the source stream while waiting for LOCK_EX.
    $fpcPath = tempnam(sys_get_temp_dir(), 'swoole_stdio_fpc_');
    Assert::string($fpcPath);
    try {
        $holder = fopen($fpcPath, 'c+');
        Assert::resource($holder);
        Assert::true(flock($holder, LOCK_EX));

        $fpcSrc = tmpfile();
        Assert::resource($fpcSrc);
        $fpcPayload = str_repeat('F', 32768);
        fwrite($fpcSrc, $fpcPayload);
        rewind($fpcSrc);

        $fpcDone = new Channel(1);
        Coroutine::create(function () use ($fpcPath, $fpcSrc, $fpcDone) {
            $fpcDone->push(file_put_contents($fpcPath, $fpcSrc, LOCK_EX));
        });
        Assert::false(@fclose($fpcSrc));

        Assert::true(flock($holder, LOCK_UN));
        Assert::true(fclose($holder));
        Assert::same($fpcDone->pop(), strlen($fpcPayload));
        Assert::true(fclose($fpcSrc));
        Assert::same(file_get_contents($fpcPath), $fpcPayload);
    } finally {
        @unlink($fpcPath);
    }

    // 7. pclose() during pending popen() read, including after disabling hooks before pclose().
    $cmd = escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg('usleep(120000); echo "popen-ok";');
    $pipe = popen($cmd, 'r');
    Assert::resource($pipe);
    $popenDone = new Channel(1);
    Coroutine::create(function () use ($pipe, $popenDone) {
        $popenDone->push(fread($pipe, 64));
    });
    Runtime::enableCoroutine(false);
    Assert::same(@pclose($pipe), -1);
    Assert::same($popenDone->pop(), 'popen-ok');
    Assert::same(pclose($pipe), 0);
    Runtime::enableCoroutine(SWOOLE_HOOK_FILE | SWOOLE_HOOK_STDIO | SWOOLE_HOOK_SLEEP | SWOOLE_HOOK_STREAM_FUNCTION | SWOOLE_HOOK_UNIX);

    // 8. stream_copy_to_stream() mmap path: disable HOOK_STDIO mid-copy while unrelated tmpfile sees STDIO.
    $src = tmpfile();
    Assert::resource($src);
    fwrite($src, str_repeat('A', 4 * 1024 * 1024));
    rewind($src);
    [$sockWrite, $sockRead] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    prefill_socket($sockWrite);
    $copyDone = new Channel(1);
    Coroutine::create(function () use ($src, $sockWrite, $copyDone) {
        $copyDone->push(@stream_copy_to_stream($src, $sockWrite));
    });
    wait_for_stream_progress($src);

    Assert::false(@fclose($src));
    Assert::false(ftruncate($src, 0));
    [$otherWrite, $otherRead] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    Assert::false(@stream_copy_to_stream($src, $otherWrite));
    fclose($otherWrite);
    fclose($otherRead);

    Runtime::enableCoroutine(SWOOLE_HOOK_FILE | SWOOLE_HOOK_SLEEP | SWOOLE_HOOK_STREAM_FUNCTION | SWOOLE_HOOK_UNIX);
    $unrelated = tmpfile();
    Assert::resource($unrelated);
    Assert::same(stream_get_meta_data($unrelated)['stream_type'], 'STDIO');
    fwrite($unrelated, 'ok');
    rewind($unrelated);
    Assert::same(fread($unrelated, 2), 'ok');
    Assert::true(fclose($unrelated));

    Assert::false(@fclose($src));
    Assert::false(ftruncate($src, 0));

    fclose($sockWrite);
    fclose($sockRead);
    Assert::false($copyDone->pop());
    Assert::true(fclose($src));

    Runtime::enableCoroutine(SWOOLE_HOOK_FILE | SWOOLE_HOOK_STDIO | SWOOLE_HOOK_SLEEP | SWOOLE_HOOK_STREAM_FUNCTION | SWOOLE_HOOK_UNIX);

    // 9. stream_copy_to_stream() filtered buffered fallback: deterministic socket backpressure.
    $filtered = tmpfile();
    Assert::resource($filtered);
    fwrite($filtered, str_repeat('a', 4 * 1024 * 1024));
    rewind($filtered);
    stream_filter_append($filtered, 'string.toupper', STREAM_FILTER_READ);
    [$sockWrite, $sockRead] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    $prefilled = prefill_socket($sockWrite);
    $filteredDone = new Channel(1);
    Coroutine::create(function () use ($filtered, $sockWrite, $filteredDone) {
        $filteredDone->push(@stream_copy_to_stream($filtered, $sockWrite));
    });
    wait_for_stream_progress($filtered);

    Assert::false(@fclose($filtered));
    // Drain the prefilled bytes first, then verify filtered uppercase data flows cleanly.
    $remainingPrefill = $prefilled;
    while ($remainingPrefill > 0) {
        $part = fread($sockRead, min(65536, $remainingPrefill));
        Assert::string($part);
        Assert::greaterThan(strlen($part), 0);
        $remainingPrefill -= strlen($part);
    }
    $got = 0;
    while (($part = fread($sockRead, 65536)) !== '' && $part !== false) {
        Assert::same(trim($part, 'A'), '');
        $got += strlen($part);
        if ($got >= 512 * 1024) {
            break;
        }
    }
    Assert::greaterThanEq($got, 512 * 1024);
    fclose($sockRead);
    Assert::false($filteredDone->pop());
    fclose($sockWrite);
    Assert::true(fclose($filtered));

    // 10. Overlapping stream_copy_to_stream() + inner fread() on spilled php://temp:
    // prefill socket and wait for copy progress so copy is guaranteed blocked in socket_write()
    // before starting inner fread() and cancelling the copy first.
    $temp = fopen('php://temp/maxmemory:1024', 'r+');
    Assert::resource($temp);
    fwrite($temp, str_repeat('T', 4 * 1024 * 1024));
    rewind($temp);
    stream_filter_append($temp, 'string.tolower', STREAM_FILTER_READ);
    [$sockWrite, $sockRead] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    prefill_socket($sockWrite);
    $tempCopyDone = new Channel(1);
    $tempReadDone = new Channel(1);
    Coroutine::create(function () use ($temp, $sockWrite, $tempCopyDone) {
        $tempCopyDone->push(@stream_copy_to_stream($temp, $sockWrite));
    });
    wait_for_stream_progress($temp);

    Coroutine::create(function () use ($temp, $tempReadDone) {
        $tempReadDone->push(@fread($temp, 3 * 1024 * 1024));
    });
    fclose($sockWrite);
    fclose($sockRead);
    Assert::false($tempCopyDone->pop());
    Assert::false(@fclose($temp));
    $innerRead = $tempReadDone->pop();
    Assert::string($innerRead);
    Assert::greaterThan(strlen($innerRead), 0);
    Assert::same(trim($innerRead, 't'), '');
    Assert::true(fclose($temp));
});

echo "DONE\n";
?>
--EXPECT--
DONE
