--TEST--
ssh2_sftp: fsync() and fdatasync() ask the server to flush an SFTP file stream
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_writes_remote();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

function ssh2t_session()
{
    $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($session === false || !ssh2t_auth($session)) {
        throw new RuntimeException('Failed to connect to the SSH fixture.');
    }
    return $session;
}

Co\run(function (): void {
    $sftp = ssh2_sftp(ssh2t_session());

    $path   = ssh2t_tempnam();
    $stream = fopen("ssh2.sftp://{$sftp}{$path}", 'w');
    fwrite($stream, 'payload');
    var_dump(fsync($stream));
    var_dump(fdatasync($stream));
    fclose($stream);
    var_dump(file_get_contents("ssh2.sftp://{$sftp}{$path}"));

    $session = ssh2t_session();
    $other   = ssh2_sftp($session);
    $stream  = fopen("ssh2.sftp://{$other}{$path}", 'r+');
    ssh2_disconnect($session);
    var_dump(fsync($stream));
    fclose($stream);

    ssh2_sftp_unlink($sftp, $path);
});
?>
--EXPECT--
bool(true)
bool(true)
string(7) "payload"
bool(false)
