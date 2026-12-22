--TEST--
swoole_runtime/file_hook: guard concurrent coroutine operations on shared stdio streams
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

Runtime::enableCoroutine(SWOOLE_HOOK_FILE | SWOOLE_HOOK_STDIO | SWOOLE_HOOK_STREAM_FUNCTION);

run(function () {
    // 1. Overlapping fread() and rewind() on a shared tmpfile() must not abort.
    $handle = tmpfile();
    Assert::resource($handle);
    fwrite($handle, str_repeat('x', 2_000_000));
    rewind($handle);
    $done = new Channel(2);
    for ($i = 0; $i < 2; ++$i) {
        Coroutine::create(function () use ($handle, $done) {
            for ($n = 0; $n < 500; ++$n) {
                if (feof($handle)) {
                    @rewind($handle);
                }
                $chunk = @fread($handle, 16384);
                Assert::true($chunk === false || ($chunk === '' || trim($chunk, 'x') === ''));
            }
            $done->push(true);
        });
    }
    $done->pop();
    $done->pop();
    fclose($handle);

    // 2. Minimal 2-coroutine fread() without rewind() on both tmpfile() and fopen():
    // must reject the overlapping read cleanly with no OOB heap bytes and no EFAULT abort.
    $path = tempnam(sys_get_temp_dir(), 'swoole_stdio_conc_');
    Assert::string($path);
    file_put_contents($path, str_repeat('A', 65536));
    try {
        foreach (['tmpfile', 'fopen'] as $kind) {
            if ($kind === 'tmpfile') {
                $fp = tmpfile();
                fwrite($fp, str_repeat('A', 65536));
                rewind($fp);
            } else {
                $fp = fopen($path, 'r');
            }
            Assert::resource($fp);

            $sawConflict = false;
            $c1Done = new Channel(1);
            $c2Done = new Channel(1);
            Coroutine::create(function () use ($fp, $c1Done) {
                $data = fread($fp, 8192);
                Assert::same($data, str_repeat('A', 8192));
                $c1Done->push(true);
            });
            Coroutine::create(function () use ($fp, &$sawConflict, $c2Done) {
                $first = @fread($fp, 8192);
                if ($first === false) {
                    $sawConflict = true;
                    Assert::false(feof($fp));
                } else {
                    Assert::same($first, str_repeat('A', 8192));
                }
                $second = @fread($fp, 8192);
                if ($second !== false) {
                    Assert::same($second, str_repeat('A', 8192));
                }
                $c2Done->push(true);
            });
            $c1Done->pop();
            $c2Done->pop();
            Assert::true($sawConflict);
            fclose($fp);
        }
    } finally {
        @unlink($path);
    }

    // 3. Small read with conflicting write, seek, truncate, sync, chunk resize + read,
    // and non-coroutine Event::defer callback during a pending read.
    $fp = tmpfile();
    Assert::resource($fp);
    $payload = str_repeat('B', 4096) . str_repeat('C', 4096) . str_repeat('D', 16384);
    fwrite($fp, $payload);
    rewind($fp);

    $readDone = new Channel(1);
    $readerStarted = false;
    Coroutine::create(function () use ($fp, $readDone, &$readerStarted) {
        $readerStarted = true;
        $one = fread($fp, 1);
        Assert::same($one, 'B');
        $readDone->push(true);
    });
    Assert::true($readerStarted);

    Assert::false(@fwrite($fp, 'Z'));
    Assert::same(fseek($fp, 0, SEEK_SET), -1);
    Assert::false(rewind($fp));
    Assert::false(ftruncate($fp, 0));
    Assert::false(@fsync($fp));
    // Growing chunk size before a rejected read must not reallocate or corrupt the active read buffer.
    Assert::greaterThan(stream_set_chunk_size($fp, 65536), 0);
    Assert::false(@fread($fp, 65536));

    $readDone->pop();
    // After the active read completes, operations succeed again and the file was not truncated or overwritten.
    Assert::true(rewind($fp));
    Assert::same(fread($fp, 8), 'BBBBBBBB');
    fclose($fp);

    // 3b. Non-coroutine Event::defer caller must also observe the busy guard during a pending read.
    $slowPipe = popen(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg('usleep(120000); echo "defer-ok";'), 'r');
    Assert::resource($slowPipe);
    $slowDone = new Channel(1);
    $deferDone = new Channel(1);
    Coroutine::create(function () use ($slowPipe, $slowDone) {
        $slowDone->push(fread($slowPipe, 32));
    });
    Event::defer(function () use ($slowPipe, $deferDone) {
        Assert::false(@fread($slowPipe, 16));
        $deferDone->push(true);
    });
    $deferDone->pop();
    Assert::same($slowDone->pop(), 'defer-ok');
    Assert::same(pclose($slowPipe), 0);

    // 4. Spilled php://temp: outer fgets() buffer + chunk resize + fclose() + stream_select() cast.
    $temp = fopen('php://temp/maxmemory:1024', 'r+');
    Assert::resource($temp);
    fwrite($temp, str_repeat('L', 16384) . "\n" . str_repeat('M', 16384) . "\n");
    rewind($temp);

    $tempDone = new Channel(1);
    Coroutine::create(function () use ($temp, $tempDone) {
        $line = fgets($temp);
        Assert::same($line, str_repeat('L', 16384) . "\n");
        $tempDone->push(true);
    });

    // stream_select() casts via PHP_STREAM_AS_FD_FOR_SELECT; PHP_STREAM_IS_STDIO must remain intact.
    $readStreams = [$temp];
    $writeStreams = null;
    $exceptStreams = null;
    $ready = @stream_select($readStreams, $writeStreams, $exceptStreams, 0, 0);
    Assert::true($ready !== false);

    Assert::greaterThan(stream_set_chunk_size($temp, 32768), 0);
    Assert::false(@fgets($temp));
    Assert::false(@fclose($temp));
    $tempDone->pop();
    Assert::same(fgets($temp), str_repeat('M', 16384) . "\n");
    Assert::true(fclose($temp));

    // 5. Concurrent shared append writes and no-op fflush() must continue to succeed without conflicts.
    $logPath = tempnam(sys_get_temp_dir(), 'swoole_stdio_append_');
    Assert::string($logPath);
    try {
        $log = fopen($logPath, 'a');
        Assert::resource($log);
        $writers = 8;
        $perWriter = 50;
        $line = str_repeat('W', 127) . "\n";
        $writeDone = new Channel($writers);
        for ($i = 0; $i < $writers; ++$i) {
            Coroutine::create(function () use ($log, $perWriter, $line, $writeDone) {
                for ($n = 0; $n < $perWriter; ++$n) {
                    Assert::same(fwrite($log, $line), strlen($line));
                    Assert::true(fflush($log));
                }
                $writeDone->push(true);
            });
        }
        for ($i = 0; $i < $writers; ++$i) {
            $writeDone->pop();
        }
        Assert::true(fclose($log));
        clearstatcache(true, $logPath);
        Assert::same(filesize($logPath), $writers * $perWriter * strlen($line));
    } finally {
        @unlink($logPath);
    }
});

echo "DONE\n";
?>
--EXPECT--
DONE
