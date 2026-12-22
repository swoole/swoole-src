--TEST--
ssh2_sftp_scandir: lists a directory with each entry's attributes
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
    $sftp = ssh2_sftp($session);
    $dir  = ssh2t_tempnam();
    ssh2_sftp_mkdir($sftp, $dir);
    file_put_contents("ssh2.sftp://{$sftp}{$dir}/123", 'data');
    ssh2_sftp_symlink($sftp, "{$dir}/123", "{$dir}/link");

    $entries = ssh2_sftp_scandir($sftp, $dir);
    $names   = array_map('strval', array_keys($entries));
    sort($names, SORT_STRING);
    var_dump($names);

    // The attributes come from the READDIR reply, which OpenSSH fills with lstat()
    var_dump($entries['123'] === ssh2_sftp_lstat($sftp, "{$dir}/123"));
    var_dump($entries['link'] === ssh2_sftp_lstat($sftp, "{$dir}/link"));

    var_dump(ssh2_sftp_scandir($sftp, "{$dir}/missing"));

    ssh2_sftp_unlink($sftp, "{$dir}/link");
    ssh2_sftp_unlink($sftp, "{$dir}/123");
    ssh2_sftp_rmdir($sftp, $dir);
});
?>
--EXPECTF--
array(4) {
  [0]=>
  string(1) "."
  [1]=>
  string(2) ".."
  [2]=>
  string(3) "123"
  [3]=>
  string(4) "link"
}
bool(true)
bool(true)

Warning: ssh2_sftp_scandir(): Failed to read remote directory in %s on line %d
bool(false)
