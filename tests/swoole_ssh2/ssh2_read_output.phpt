--TEST--
SSH2 read_output reads stdout and stderr in one coroutine
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

Co\run(function (): void {
    $connect = function () {
        $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
        if ($session === false || !ssh2t_auth($session)) {
            throw new RuntimeException('Failed to connect to the SSH fixture.');
        }
        return $session;
    };
    $session = $connect();

    $drain = function ($stdout, $stderr, int $length = 8192, float $timeout = 5.0): array {
        $out = '';
        $err = '';
        while (($chunks = ssh2_read_output($stdout, $stderr, $length, $timeout)) !== null) {
            if ($chunks === false) {
                throw new RuntimeException('Unexpected ssh2_read_output() failure.');
            }
            if ($chunks === []) {
                throw new RuntimeException('Unexpected ssh2_read_output() timeout.');
            }
            if (isset($chunks[SSH2_STREAM_STDIO])) {
                $out .= $chunks[SSH2_STREAM_STDIO];
            }
            if (isset($chunks[SSH2_STREAM_STDERR])) {
                $err .= $chunks[SSH2_STREAM_STDERR];
            }
        }
        return [$out, $err];
    };

    // Output on stdout only, blocking mode restored, completion and exit status preserved
    $stdout = ssh2_exec($session, 'printf stdout-only; exit 3');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    [$out, $err] = $drain($stdout, $stderr);
    var_dump($out, $err);
    var_dump(stream_get_meta_data($stdout)['blocked'], stream_get_meta_data($stderr)['blocked']);
    var_dump(feof($stdout), feof($stderr), stream_get_meta_data($stdout)['exit_status']);
    fclose($stderr);
    fclose($stdout);

    // Delayed output on stderr only while another coroutine keeps ticking
    $ticks = 0;
    $done = false;
    go(function () use (&$ticks, &$done): void {
        while (!$done) {
            $ticks++;
            Co::sleep(0.05);
        }
    });
    $stdout = ssh2_exec($session, 'sleep 0.35; printf stderr-only >&2; exit 4');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    $before = $ticks;
    [$out, $err] = $drain($stdout, $stderr);
    $done = true;
    var_dump($out, $err, $ticks - $before >= 4, stream_get_meta_data($stdout)['exit_status']);
    fclose($stderr);
    fclose($stdout);

    // Interleaved stdout and stderr with delayed remote close
    $stdout = ssh2_exec(
        $session,
        'printf out1; sleep 0.05; printf err1 >&2; sleep 0.05; printf out2; printf err2 >&2; exec 1>&- 2>&-; sleep 0.25; exit 7'
    );
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    $started = microtime(true);
    [$out, $err] = $drain($stdout, $stderr);
    var_dump($out, $err, microtime(true) - $started >= 0.25, stream_get_meta_data($stdout)['exit_status']);
    fclose($stderr);
    fclose($stdout);

    // Partial fread() on both streams followed by zero-timeout ssh2_read_output(), then wait for suffix
    $stdout = ssh2_exec($session, 'printf abcdef; printf 123456 >&2; read line; printf ghij; printf 7890 >&2');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    $readPrefix = function ($stream, int $len): string {
        $buf = '';
        while (strlen($buf) < $len) {
            $chunk = fread($stream, $len - strlen($buf));
            if ($chunk === false || $chunk === '') {
                throw new RuntimeException('Failed to read initial prefix.');
            }
            $buf .= $chunk;
        }
        return $buf;
    };
    $firstOut = $readPrefix($stdout, 2);
    $firstErr = $readPrefix($stderr, 2);
    stream_set_blocking($stdout, false);
    $buffered = ssh2_read_output($stdout, $stderr, 3, 0);
    var_dump($buffered);
    fwrite($stdout, "go\n");
    [$restOut, $restErr] = $drain($stdout, $stderr, 3, 5.0);
    var_dump(
        $firstOut . ($buffered[SSH2_STREAM_STDIO] ?? '') . $restOut,
        $firstErr . ($buffered[SSH2_STREAM_STDERR] ?? '') . $restErr
    );
    var_dump(stream_get_meta_data($stdout)['blocked'], stream_get_meta_data($stderr)['blocked']);
    fclose($stderr);
    fclose($stdout);

    // Partial ssh2_read_output() followed by another ssh2_read_output() and fread() on unbuffered streams
    $stdout = ssh2_exec($session, 'printf 1234567890; printf ABCDEFGHIJ >&2');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    stream_set_read_buffer($stdout, 0);
    stream_set_read_buffer($stderr, 0);
    $chunks1 = ssh2_read_output($stdout, $stderr, 4, 5.0);
    $chunks2 = ssh2_read_output($stdout, $stderr, 4, 5.0);
    $validPartial = static function ($chunks): bool {
        if (!is_array($chunks) || $chunks === []) {
            return false;
        }
        foreach ($chunks as $data) {
            if (!is_string($data) || $data === '' || strlen($data) > 4) {
                return false;
            }
        }
        return true;
    };
    var_dump($validPartial($chunks1), $validPartial($chunks2));
    $gotOut = ($chunks1[SSH2_STREAM_STDIO] ?? '') . ($chunks2[SSH2_STREAM_STDIO] ?? '');
    $gotErr = ($chunks1[SSH2_STREAM_STDERR] ?? '') . ($chunks2[SSH2_STREAM_STDERR] ?? '');
    $gotOut .= stream_get_contents($stdout);
    $gotErr .= stream_get_contents($stderr);
    var_dump($gotOut, $gotErr);
    fclose($stderr);
    fclose($stdout);

    // Nonblocking timeout=0, positive timeout, timed_out flag, and retry after timeout
    $stdout = ssh2_exec($session, 'sleep 0.55; printf late-out');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    var_dump(ssh2_read_output($stdout, $stderr, 8192, 0));
    var_dump(stream_get_meta_data($stdout)['timed_out'], stream_get_meta_data($stderr)['timed_out']);
    $started = microtime(true);
    var_dump(ssh2_read_output($stdout, $stderr, 8192, 0.25));
    var_dump(microtime(true) - $started >= 0.2);
    var_dump(stream_get_meta_data($stdout)['timed_out'], stream_get_meta_data($stderr)['timed_out']);
    [$out, $err] = $drain($stdout, $stderr);
    var_dump($out, $err, stream_get_meta_data($stdout)['timed_out']);
    fclose($stderr);
    fclose($stdout);

    // Quiet target command alongside an active sibling channel emitting past the ceiling
    $targetOut = ssh2_exec($session, 'sleep 2');
    $targetErr = ssh2_fetch_stream($targetOut, SSH2_STREAM_STDERR);
    $siblingOut = ssh2_exec($session, 'for i in 1 2 3 4 5 6 7 8 9 10 11 12; do printf "s%02d" "$i"; sleep 0.12; done');
    $siblingErr = ssh2_fetch_stream($siblingOut, SSH2_STREAM_STDERR);
    $started = microtime(true);
    var_dump(ssh2_read_output($targetOut, $targetErr, 8192, 0.45));
    $elapsed = microtime(true) - $started;
    var_dump($elapsed >= 0.4 && $elapsed < 1.1);
    [$sibOut, $sibErr] = $drain($siblingOut, $siblingErr);
    var_dump($sibOut, $sibErr);
    fclose($siblingErr);
    fclose($siblingOut);
    fclose($targetErr);
    fclose($targetOut);

    // Cancelled by another coroutine (exercises default timeout)
    $stdout = ssh2_exec($session, 'sleep 3');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    $cid = Co::getCid();
    go(function () use ($cid): void {
        Co::sleep(0.15);
        Co::cancel($cid);
    });
    $started = microtime(true);
    var_dump(ssh2_read_output($stdout, $stderr));
    var_dump(microtime(true) - $started < 1.0);
    fclose($stderr);
    fclose($stdout);

    // Validation failures
    $stdout = ssh2_exec($session, 'sleep 1');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    $otherOut = ssh2_exec($session, 'sleep 1');
    $otherErr = ssh2_fetch_stream($otherOut, SSH2_STREAM_STDERR);
    $mem = fopen('php://memory', 'r+');
    $tunnel = ssh2_tunnel($session, TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    $tunnelErr = ssh2_fetch_stream($tunnel, SSH2_STREAM_STDERR);

    var_dump(ssh2_read_output($stderr, $stdout));
    var_dump(ssh2_read_output($stdout, $otherErr));
    var_dump(ssh2_read_output($mem, $stderr));
    var_dump(ssh2_read_output($tunnel, $tunnelErr));
    var_dump(ssh2_read_output($stdout, $stderr, 0));
    var_dump(ssh2_read_output($stdout, $stderr, 8192, INF));

    fclose($tunnelErr);
    fclose($tunnel);
    fclose($mem);
    fclose($otherErr);
    fclose($otherOut);
    fclose($stderr);
    try {
        ssh2_read_output($stdout, $stderr);
        echo "expected TypeError\n";
    } catch (TypeError $e) {
        echo "TypeError\n";
    }
    fclose($stdout);

    ssh2_disconnect($session);
});
?>
--EXPECTF--
string(11) "stdout-only"
string(0) ""
bool(true)
bool(true)
bool(true)
bool(true)
int(3)
string(0) ""
string(11) "stderr-only"
bool(true)
int(4)
string(8) "out1out2"
string(8) "err1err2"
bool(true)
int(7)
array(2) {
  [0]=>
  string(3) "cde"
  [1]=>
  string(3) "345"
}
string(10) "abcdefghij"
string(10) "1234567890"
bool(false)
bool(true)
bool(true)
bool(true)
string(10) "1234567890"
string(10) "ABCDEFGHIJ"
array(0) {
}
bool(false)
bool(false)
array(0) {
}
bool(true)
bool(true)
bool(true)
string(8) "late-out"
string(0) ""
bool(false)
array(0) {
}
bool(true)
string(36) "s01s02s03s04s05s06s07s08s09s10s11s12"
string(0) ""
bool(false)
bool(true)

Warning: ssh2_read_output(): Expected stdout (SSH2_STREAM_STDIO) and stderr (SSH2_STREAM_STDERR) streams in %s on line %d
bool(false)

Warning: ssh2_read_output(): Provided streams must belong to the same SSH2 channel in %s on line %d
bool(false)

Warning: ssh2_read_output(): Provided streams must be of type SSH2 Channel in %s on line %d
bool(false)

Warning: ssh2_read_output(): Provided streams must belong to an SSH2 command or shell channel in %s on line %d
bool(false)

Warning: ssh2_read_output(): Argument #3 ($length) must be greater than 0 in %s on line %d
bool(false)

Warning: ssh2_read_output(): Argument #4 ($timeout) must be finite and less than %s in %s on line %d
bool(false)
TypeError
