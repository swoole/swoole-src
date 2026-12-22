--TEST--
SSH2 channel stream closed by another coroutine during a blocking read or write
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

$session2 = $channel2 = null;

Co\run(function () use (&$session2, &$channel2): void {
    $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);

    if ($session === false || !ssh2t_auth($session)) {
        throw new RuntimeException('Failed to connect to the SSH fixture.');
    }

    $channel = ssh2_exec($session, 'read line; sleep 1; echo late');
    fwrite($channel, "x\n");

    go(function () use ($channel): void {
        var_dump(fread($channel, 100));
    });

    Co::sleep(0.1);
    var_dump(fclose($channel));

    // The command never reads stdin, so the write blocks once the channel window is full.
    $channel = ssh2_exec($session, 'sleep 3');

    go(function () use ($channel): void {
        $written = fwrite($channel, str_repeat('x', 16 << 20));
        echo 'writer: ';
        var_dump($written === false || $written < 16 << 20);
    });

    Co::sleep(0.5);
    var_dump(fclose($channel));

    // Remote closes stdout/stderr immediately so the second read blocks in libssh2_channel_wait_closed().
    $channel = ssh2_exec($session, 'printf ready; exec 1>&- 2>&-; sleep 2; exit 7');
    stream_set_read_buffer($channel, 0);
    $ready = '';
    while ($ready !== 'ready') {
        $chunk = fread($channel, 5 - strlen($ready));
        if ($chunk === false || $chunk === '') {
            throw new RuntimeException('Failed to read initial output before EOF.');
        }
        $ready .= $chunk;
    }

    $waitClosedStarted = microtime(true);
    $waitClosedElapsed = null;
    go(function () use ($channel, $waitClosedStarted, &$waitClosedElapsed): void {
        echo 'wait_closed: ';
        var_dump(fread($channel, 1));
        $waitClosedElapsed = microtime(true) - $waitClosedStarted;
    });

    Co::sleep(0.15);
    var_dump(fclose($channel));
    echo 'wait_closed_fast: ';
    var_dump($waitClosedElapsed !== null && $waitClosedElapsed < 1.0);

    // Fetching and closing a sibling stream while the original stream is blocked must leave it alone.
    $channel = ssh2_exec($session, 'sleep 0.3; printf sibling-ok');
    $siblingOutput = null;
    $siblingDone = new Swoole\Coroutine\Channel(1);

    go(function () use ($channel, &$siblingOutput, $siblingDone): void {
        $siblingOutput = stream_get_contents($channel);
        $siblingDone->push(true);
    });

    Co::sleep(0.1);
    $stderr = ssh2_fetch_stream($channel, SSH2_STREAM_STDERR);
    var_dump(fclose($stderr));
    var_dump($siblingDone->pop(5));
    var_dump($siblingOutput);
    var_dump(fclose($channel));

    // Closing a previously written original stream while its fetched stderr stream is blocked must
    // skip the close-time flush and leave the stderr reader undisturbed.
    $channel = ssh2_exec($session, 'read line; sleep 0.3; printf stderr-ok >&2');
    fwrite($channel, "x\n");
    $stderr = ssh2_fetch_stream($channel, SSH2_STREAM_STDERR);
    $stderrOutput = null;
    $stderrDone = new Swoole\Coroutine\Channel(1);

    go(function () use ($stderr, &$stderrOutput, $stderrDone): void {
        $stderrOutput = stream_get_contents($stderr);
        $stderrDone->push(true);
    });

    Co::sleep(0.1);
    var_dump(fclose($channel));
    var_dump($stderrDone->pop(5));
    var_dump($stderrOutput);
    var_dump(fclose($stderr));

    // A buffered write filter flushes final bytes through ops->write during fclose() before ops->close().
    $filterWarnings = [];
    set_error_handler(function (int $level, string $message) use (&$filterWarnings): bool {
        $filterWarnings[] = $message;
        return true;
    });

    $channel = ssh2_exec($session, 'cat >/dev/null');
    stream_filter_append($channel, 'convert.base64-encode', STREAM_FILTER_WRITE);
    fwrite($channel, 'abcd');

    go(function () use ($channel): void {
        echo 'filter_reader: ';
        var_dump(fread($channel, 100));
    });

    Co::sleep(0.1);
    var_dump(fclose($channel) === (PHP_VERSION_ID < 80600));

    // Same close-time filtered write when a fetched stderr sibling owns the session socket.
    $channel = ssh2_exec($session, 'sleep 0.3; printf filter-stderr-ok >&2');
    stream_filter_append($channel, 'convert.base64-encode', STREAM_FILTER_WRITE);
    fwrite($channel, 'abcd');
    $stderr = ssh2_fetch_stream($channel, SSH2_STREAM_STDERR);
    $filterStderrOutput = null;
    $filterStderrDone = new Swoole\Coroutine\Channel(1);

    go(function () use ($stderr, &$filterStderrOutput, $filterStderrDone): void {
        $filterStderrOutput = stream_get_contents($stderr);
        $filterStderrDone->push(true);
    });

    Co::sleep(0.1);
    var_dump(fclose($channel) === (PHP_VERSION_ID < 80600));
    var_dump($filterStderrDone->pop(5));
    var_dump($filterStderrOutput);
    var_dump(fclose($stderr));
    restore_error_handler();
    var_dump($filterWarnings);

    // Immediate session reuse by the resumed reader must not stall the closer's unbind wait.
    $channel = ssh2_exec($session, 'sleep 3');
    $reused = null;
    $reuseDone = new Swoole\Coroutine\Channel(1);

    go(function () use ($session, $channel, &$reused, $reuseDone): void {
        echo 'reuse_reader: ';
        var_dump(fread($channel, 100));
        $next = ssh2_exec($session, 'printf reused');
        $reused = stream_get_contents($next);
        fclose($next);
        $reuseDone->push(true);
    });

    Co::sleep(0.1);
    var_dump(fclose($channel));
    var_dump($reuseDone->pop(5));
    var_dump($reused);

    $channel = ssh2_exec($session, 'printf usable');
    var_dump(stream_get_contents($channel));
    fclose($channel);
    ssh2_disconnect($session);

    // Prepare a second session for non-coroutine close where the resumed reader disconnects.
    $session2 = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($session2 === false || !ssh2t_auth($session2)) {
        throw new RuntimeException('Failed to connect the second SSH fixture.');
    }
    $channel2 = ssh2_exec($session2, 'sleep 3');
    if ($channel2 === false) {
        throw new RuntimeException('Failed to open the second SSH channel.');
    }
});

$outsideReader = [];
go(function () use ($session2, $channel2, &$outsideReader): void {
    $outsideReader[] = fread($channel2, 100);
    ssh2_disconnect($session2);
    $outsideReader[] = 'disconnected';
});

$outsideClosed = fclose($channel2);
Swoole\Event::wait();

var_dump($outsideReader);
var_dump($outsideClosed);
?>
--EXPECT--
bool(false)
bool(true)
writer: bool(true)
bool(true)
wait_closed: bool(false)
bool(true)
wait_closed_fast: bool(true)
bool(true)
bool(true)
string(10) "sibling-ok"
bool(true)
bool(true)
bool(true)
string(9) "stderr-ok"
bool(true)
filter_reader: bool(false)
bool(true)
bool(true)
bool(true)
string(16) "filter-stderr-ok"
bool(true)
array(2) {
  [0]=>
  string(82) "fclose(): Unable to write buffered channel output while the session socket is busy"
  [1]=>
  string(82) "fclose(): Unable to write buffered channel output while the session socket is busy"
}
reuse_reader: bool(false)
bool(true)
bool(true)
string(6) "reused"
string(6) "usable"
array(2) {
  [0]=>
  bool(false)
  [1]=>
  string(12) "disconnected"
}
bool(true)
