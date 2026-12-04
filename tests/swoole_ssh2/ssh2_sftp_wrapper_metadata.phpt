--TEST--
ssh2_sftp: touch(), chmod(), chown() and chgrp() work on SFTP URLs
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

    // A missing file is created with the given times
    var_dump(touch($url, 1000000000, 1100000000));
    $stat = ssh2_sftp_stat($sftp, $path);
    var_dump($stat['size'], $stat['mtime'], $stat['atime']);

    // A modification time alone sets both, and the cached stat is cleared
    var_dump(filemtime($url));
    var_dump(touch($url, 1200000000));
    var_dump(filemtime($url), fileatime($url));

    // Without times, both are set to the current time
    $before = time();
    var_dump(touch($url));
    $after = time();
    $stat = ssh2_sftp_stat($sftp, $path);
    var_dump($stat['mtime'] >= $before && $stat['mtime'] <= $after, $stat['atime'] === $stat['mtime']);

    var_dump(chmod($url, 0600));
    var_dump(decoct(fileperms($url) & 0777));

    // Changing only the owner or the group leaves the other ID unchanged, which a non-root user may do
    var_dump(chown($url, $stat['uid']), chgrp($url, $stat['gid']));

    // SFTP v3 only carries numeric IDs
    var_dump(chown($url, TEST_SSH2_USER));

    var_dump(touch("ssh2.sftp://{$sftp}{$path}-missing/file"));

    ssh2_sftp_unlink($sftp, $path);
});
?>
--EXPECT--
bool(true)
int(0)
int(1000000000)
int(1100000000)
int(1000000000)
bool(true)
int(1200000000)
int(1200000000)
bool(true)
bool(true)
bool(true)
bool(true)
string(3) "600"
bool(true)
bool(true)
bool(false)
bool(false)
