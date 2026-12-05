--TEST--
ssh2_sftp_posix_rename: replaces an existing destination
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_writes_remote();
skip('libssh2 1.11.1 or newer is required', !function_exists('ssh2_sftp_posix_rename'));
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
    $path = ssh2t_tempnam();
    $url  = "ssh2.sftp://{$sftp}{$path}";

    file_put_contents($url, 'new');
    file_put_contents("{$url}-dest", 'old');

    // Prime PHP's stat cache, which the rename must clear
    var_dump(file_exists($url));
    var_dump(ssh2_sftp_posix_rename($sftp, $path, "{$path}-dest"));
    var_dump(file_exists($url), file_get_contents("{$url}-dest"));

    var_dump(ssh2_sftp_posix_rename($sftp, $path, "{$path}-dest"));

    ssh2_sftp_unlink($sftp, "{$path}-dest");
});
?>
--EXPECT--
bool(true)
bool(true)
bool(false)
string(3) "new"
bool(false)
