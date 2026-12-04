--TEST--
ssh2_sftp: SFTP file streams seek to absolute positions and reject negative ones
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
    $path = ssh2t_tempnam();
    $url  = "ssh2.sftp://{$sftp}{$path}";

    $stream = fopen($url, 'w+');
    fwrite($stream, 'abcdef');
    var_dump(rewind($stream), fread($stream, 3));
    var_dump(fseek($stream, 2), fread($stream, 2));
    var_dump(fseek($stream, 2));
    var_dump(fseek($stream, -100, SEEK_END), ftell($stream));
    var_dump(fseek($stream, -100, SEEK_CUR), ftell($stream));
    fclose($stream);

    var_dump(file_get_contents($url, false, null, 3));

    // PHP seeks back to the read position before writing after a partial read
    $stream = fopen($url, 'r+');
    var_dump(fread($stream, 2), fwrite($stream, 'Y'));
    fclose($stream);
    var_dump(file_get_contents($url));

    ssh2_sftp_unlink($sftp, $path);
});
?>
--EXPECT--
bool(true)
string(3) "abc"
int(0)
string(2) "cd"
int(0)
int(-1)
int(2)
int(-1)
int(2)
string(3) "def"
string(2) "ab"
int(1)
string(6) "abYdef"
