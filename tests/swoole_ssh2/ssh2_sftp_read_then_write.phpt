--TEST--
ssh2_sftp: a write after a read on the same SFTP stream lands at the read position
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_writes_remote();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

Co\run(function (): void {
    $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($session === false || !ssh2t_auth($session)) {
        throw new RuntimeException('Failed to connect to the SSH fixture.');
    }
    ssh2_set_timeout($session, 5);
    $sftp  = ssh2_sftp($session);
    $paths = [ssh2t_tempnam(), ssh2t_tempnam(), ssh2t_tempnam(), ssh2t_tempnam()];
    $urls  = array_map(fn (string $path): string => "ssh2.sftp://{$sftp}{$path}", $paths);

    // The read consumes PHP's buffer exactly while libssh2 still has read-ahead requests in flight
    file_put_contents($urls[0], str_repeat('a', 100000));
    $stream = fopen($urls[0], 'r+');
    var_dump(strlen(fread($stream, 8192)), fwrite($stream, 'X'));
    fclose($stream);
    $contents = file_get_contents($urls[0]);
    var_dump(strlen($contents), strpos($contents, 'X'));

    file_put_contents($urls[1], "line1\nline2");
    $stream = fopen($urls[1], 'r+');
    var_dump(stream_get_contents($stream), fwrite($stream, "\n"));
    fclose($stream);
    var_dump(file_get_contents($urls[1]));

    // A read filter changes how many bytes PHP counts, but the write still follows the bytes read from the server
    file_put_contents($urls[3], 'abcdef');
    $stream = fopen($urls[3], 'r+');
    stream_filter_append($stream, 'convert.base64-encode', STREAM_FILTER_READ);
    var_dump(stream_get_contents($stream), fwrite($stream, 'X'));
    fclose($stream);
    var_dump(file_get_contents($urls[3]));

    // Later writes on the same SFTP session still work
    var_dump(file_put_contents($urls[2], 'fresh'), file_get_contents($urls[2]));

    foreach ($paths as $path) {
        ssh2_sftp_unlink($sftp, $path);
    }
});
?>
--EXPECT--
int(8192)
int(1)
int(100000)
int(8192)
string(11) "line1
line2"
int(1)
string(12) "line1
line2
"
string(8) "YWJjZGVm"
int(1)
string(7) "abcdefX"
int(5)
string(5) "fresh"
