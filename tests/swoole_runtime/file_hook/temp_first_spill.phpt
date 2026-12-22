--TEST--
swoole_runtime/file_hook: guard php://temp and data:// first spill to disk across coroutine yields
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
use Swoole\Runtime;

use function Swoole\Coroutine\run;

Runtime::enableCoroutine(SWOOLE_HOOK_FILE | SWOOLE_HOOK_STDIO | SWOOLE_HOOK_SLEEP | SWOOLE_HOOK_STREAM_FUNCTION | SWOOLE_HOOK_UNIX);

run(function () {
    // 1. Write spill with a newer same-length nonmatching php://temp decoy in EG(regular_list):
    // competing ops on the spilling stream are rejected cleanly without affecting the decoy or losing data.
    $temp = fopen('php://temp/maxmemory:2048', 'r+');
    Assert::resource($temp);
    Assert::same(fwrite($temp, str_repeat('A', 1024)), 1024);

    $decoy = fopen('php://temp/maxmemory:4096', 'r+');
    Assert::resource($decoy);
    Assert::same(fwrite($decoy, str_repeat('D', 1024)), 1024);

    $spillDone = new Channel(1);
    Coroutine::create(function () use ($temp, $spillDone) {
        $spillDone->push(fwrite($temp, str_repeat('B', 2048)));
    });

    // Decoy has the same buffer length as $temp, exercising buffer-pointer identity rather than length alone.
    Assert::same(fwrite($decoy, 'ok'), 2);
    Assert::true(fclose($decoy));

    // Competing operations on the spilling php://temp must fail cleanly with original data preserved.
    Assert::same(stream_get_meta_data($temp)['stream_type'], 'TEMP');
    Assert::false(@fwrite($temp, str_repeat('C', 2048)));
    Assert::false(@fwrite($temp, 'Z'));
    Assert::false(@fread($temp, 16));
    Assert::same(fseek($temp, 0, SEEK_SET), -1);
    Assert::false(rewind($temp));
    Assert::false(ftruncate($temp, 0));
    Assert::false(@fclose($temp));

    $r = [$temp];
    $w = null;
    $e = null;
    Assert::false(@stream_select($r, $w, $e, 0, 0));

    $other = fopen('php://memory', 'r+');
    Assert::resource($other);
    fwrite($other, 'copy-data');
    rewind($other);
    Assert::false(@stream_copy_to_stream($temp, $other));
    Assert::false(@stream_copy_to_stream($other, $temp));
    Assert::same(ftell($other), 0);
    Assert::true(fclose($other));

    Assert::same($spillDone->pop(), 2048);
    Assert::true(rewind($temp));
    Assert::same(stream_get_contents($temp), str_repeat('A', 1024) . str_repeat('B', 2048));
    Assert::true(fclose($temp));

    // 2. php_stream_temp_cast first spill via stream_select() guards competing close/write/truncate/cast.
    $castTemp = fopen('php://temp/maxmemory:65536', 'r+');
    Assert::resource($castTemp);
    Assert::same(fwrite($castTemp, str_repeat('M', 32768)), 32768);
    $castDone = new Channel(1);
    Coroutine::create(function () use ($castTemp, $castDone) {
        $r = [$castTemp];
        $w = null;
        $e = null;
        $castDone->push(@stream_select($r, $w, $e, 0, 0));
    });

    Assert::false(@fclose($castTemp));
    Assert::false(@fwrite($castTemp, 'Z'));
    Assert::false(ftruncate($castTemp, 0));
    $r2 = [$castTemp];
    $w2 = null;
    $e2 = null;
    Assert::false(@stream_select($r2, $w2, $e2, 0, 0));

    Assert::same($castDone->pop(), 1);
    Assert::true(rewind($castTemp));
    Assert::same(stream_get_contents($castTemp), str_repeat('M', 32768));
    Assert::true(fclose($castTemp));

    // 3. data:// (php_stream_rfc2397_ops) cast first spill preserves RFC2397 metadata and guards close/read.
    $dataStream = fopen('data://text/plain,' . str_repeat('R', 32768), 'r');
    Assert::resource($dataStream);
    $dataDone = new Channel(1);
    Coroutine::create(function () use ($dataStream, $dataDone) {
        $r = [$dataStream];
        $w = null;
        $e = null;
        $dataDone->push(@stream_select($r, $w, $e, 0, 0));
    });

    $dataMeta = stream_get_meta_data($dataStream);
    Assert::same($dataMeta['stream_type'], 'RFC2397');
    Assert::same($dataMeta['mediatype'], 'text/plain');
    Assert::false(@fclose($dataStream));
    Assert::false(@fread($dataStream, 16));
    Assert::same($dataDone->pop(), 1);
    Assert::true(rewind($dataStream));
    Assert::same(stream_get_contents($dataStream), str_repeat('R', 32768));
    Assert::true(fclose($dataStream));

    // 4. Outer stream_copy_to_stream($sock, $temp) crossing maxmemory retains NO_FCLOSE after the spill exits.
    $copyTemp = fopen('php://temp/maxmemory:2048', 'r+');
    Assert::resource($copyTemp);
    Assert::same(fwrite($copyTemp, str_repeat('A', 1024)), 1024);
    [$sockRead, $sockWrite] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    $copyDone = new Channel(1);
    Coroutine::create(function () use ($sockRead, $copyTemp, $copyDone) {
        $copyDone->push(stream_copy_to_stream($sockRead, $copyTemp));
    });

    Assert::same(fwrite($sockWrite, str_repeat('B', 2048)), 2048);
    for ($i = 0; $i < 200 && ftell($copyTemp) < 3072; ++$i) {
        Coroutine::sleep(0.005);
    }
    Assert::same(ftell($copyTemp), 3072);
    // Spill has completed and restored php_stream_temp_ops, but the outer copy is still suspended on $sockRead.
    Assert::false(@fclose($copyTemp));

    Assert::same(fwrite($sockWrite, str_repeat('C', 1024)), 1024);
    Assert::true(fclose($sockWrite));
    Assert::same($copyDone->pop(), 3072);
    Assert::true(fclose($sockRead));
    Assert::true(rewind($copyTemp));
    Assert::same(stream_get_contents($copyTemp), str_repeat('A', 1024) . str_repeat('B', 2048) . str_repeat('C', 1024));
    Assert::true(fclose($copyTemp));

    // 5. Filtered fread() > 8192 bytes continues to read the full requested length both before and after spilling.
    $filtered = fopen('php://temp/maxmemory:65536', 'r+');
    Assert::resource($filtered);
    Assert::same(fwrite($filtered, str_repeat('a', 32768)), 32768);
    Assert::true(rewind($filtered));
    stream_filter_append($filtered, 'string.toupper', STREAM_FILTER_READ);
    Assert::same(fread($filtered, 16384), str_repeat('A', 16384));

    Assert::true(rewind($filtered));
    Assert::same(fwrite($filtered, str_repeat('b', 80000)), 80000);
    Assert::true(rewind($filtered));
    Assert::same(fread($filtered, 16384), str_repeat('B', 16384));
    Assert::true(fclose($filtered));
});

echo "DONE\n";
?>
--EXPECT--
DONE
