--TEST--
SSH2 read_output preserves filter errors and rejects concurrent session waits
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

class FailedReadFilter extends php_user_filter
{
    public function filter($in, $out, &$consumed, bool $closing): int
    {
        while ($bucket = stream_bucket_make_writeable($in)) {
            $consumed += $bucket->datalen;
        }
        return PSFS_ERR_FATAL;
    }
}

stream_filter_register('ssh2.fail', FailedReadFilter::class);
Co\run(function (): void {
    $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($session === false || !ssh2t_auth($session)) {
        throw new RuntimeException('Failed to connect to the SSH fixture.');
    }

    foreach ([SSH2_STREAM_STDERR, SSH2_STREAM_STDIO] as $failed) {
        $stdout = ssh2_exec($session, 'printf AB; printf CD >&2');
        $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
        $streams = [$stdout, $stderr];
        // Leave one byte on each stream without passing buffered data to the filter at attachment.
        stream_set_chunk_size($streams[$failed], 1);
        fread($stdout, 1);
        fread($stderr, 1);
        stream_filter_append($streams[$failed], 'ssh2.fail', STREAM_FILTER_READ);
        var_dump(ssh2_read_output($stdout, $stderr, 1, 5));
        var_dump(ssh2_read_output($stdout, $stderr, 1, 5));
        fclose($stderr);
        fclose($stdout);
    }

    // Both channels share a socket. Reject a second reader even when it requests an immediate check.
    $waiting = ssh2_exec($session, 'read line');
    $waitingErr = ssh2_fetch_stream($waiting, SSH2_STREAM_STDERR);
    $stdout = ssh2_exec($session, 'printf sibling');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    $cid = go(function () use ($waiting, $waitingErr): void {
        var_dump(ssh2_read_output($waiting, $waitingErr, 8192, 5));
    });
    var_dump(ssh2_read_output($stdout, $stderr, 8192, 0));
    var_dump(Co::cancel($cid));
    var_dump(ssh2_read_output($stdout, $stderr, 8192, 5));
    fwrite($waiting, "done\n");
    fclose($waitingErr);
    fclose($waiting);
    fclose($stderr);
    fclose($stdout);
    ssh2_disconnect($session);
});
?>
--EXPECTF--
array(1) {
  [0]=>
  string(1) "B"
}
bool(false)
array(1) {
  [1]=>
  string(1) "D"
}
bool(false)

Warning: ssh2_read_output(): Another coroutine is waiting on the SSH2 session socket in %s on line %d
bool(false)
bool(false)
bool(true)
array(1) {
  [0]=>
  string(7) "sibling"
}
