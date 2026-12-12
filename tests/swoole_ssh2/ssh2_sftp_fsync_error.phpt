--TEST--
ssh2_sftp: fsync() and fdatasync() return false when the server fails to flush
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_needs_fsync_error_path();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

Co\run(function (): void {
    $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($session === false || !ssh2t_auth($session)) {
        throw new RuntimeException('Failed to connect to the SSH fixture.');
    }
    $sftp = ssh2_sftp($session);

    // CI points this at /dev/null, which Linux refuses to sync. 'r+' can't create or truncate it.
    $stream = fopen('ssh2.sftp://' . $sftp . TEST_SSH2_FSYNC_ERROR_PATH, 'r+');
    var_dump(fsync($stream));
    var_dump(fdatasync($stream));
    fclose($stream);
});
?>
--EXPECT--
bool(false)
bool(false)
