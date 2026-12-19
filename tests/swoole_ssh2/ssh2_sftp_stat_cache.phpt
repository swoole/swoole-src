--TEST--
ssh2_sftp: SFTP changes clear PHP's stat cache for the changed path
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
    $url  = 'ssh2.sftp://' . (int) $sftp . $path;

    // Each check reads the same URL straight after the change, so only a cleared cache sees it
    file_put_contents($url, 'data');
    var_dump(file_exists($url), unlink($url), file_exists($url));

    file_put_contents($url, 'data');
    var_dump(file_exists($url), rename($url, "{$url}-a"), file_exists($url));
    unlink("{$url}-a");

    mkdir($url);
    var_dump(is_dir($url), rmdir($url), is_dir($url));

    file_put_contents($url, 'short');
    var_dump(filesize($url));
    $stream = fopen($url, 'w');
    var_dump(filesize($url));
    fwrite($stream, 'a longer line');
    var_dump(filesize($url));
    fclose($stream);

    var_dump(file_exists($url), ssh2_sftp_unlink($sftp, $path), file_exists($url));

    file_put_contents($url, 'data');
    var_dump(file_exists($url), ssh2_sftp_rename($sftp, $path, "{$path}-b"), file_exists($url));
    ssh2_sftp_unlink($sftp, "{$path}-b");

    ssh2_sftp_mkdir($sftp, $path);
    var_dump(is_dir($url), ssh2_sftp_rmdir($sftp, $path), is_dir($url));

    file_put_contents($url, 'data');
    ssh2_sftp_chmod($sftp, $path, 0640);
    printf("%o\n", fileperms($url) & 0777);
    ssh2_sftp_chmod($sftp, $path, 0600);
    printf("%o\n", fileperms($url) & 0777);
    ssh2_sftp_unlink($sftp, $path);
});
?>
--EXPECT--
bool(true)
bool(true)
bool(false)
bool(true)
bool(true)
bool(false)
bool(true)
bool(true)
bool(false)
int(5)
int(0)
int(13)
bool(true)
bool(true)
bool(false)
bool(true)
bool(true)
bool(false)
bool(true)
bool(true)
bool(false)
640
600
