--TEST--
ssh2_scp_send() preserves timestamps and transfers files larger than the channel window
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
    $ssh = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($ssh === false || !ssh2t_auth($ssh)) {
        throw new RuntimeException('Failed to connect to the SSH fixture.');
    }

    $sftp = ssh2_sftp($ssh);
    $mtime = 978307200;
    $atime = 946684800;
    $local = tempnam(sys_get_temp_dir(), 'ssh2_scp_send_');
    $downloaded = tempnam(sys_get_temp_dir(), 'ssh2_scp_recv_');
    $remote = ssh2t_tempnam();

    try {
        foreach (['hello scp', '', str_repeat('a', 3 * 1024 * 1024)] as $payload) {
            file_put_contents($local, $payload);
            touch($local, $mtime, $atime);
            clearstatcache(true, $local);

            var_dump(ssh2_scp_send($ssh, $local, $remote));
            $stat = ssh2_sftp_stat($sftp, $remote);
            // Check both timestamps before downloading the file changes its access time.
            var_dump($stat['mtime'] === $mtime, $stat['atime'] === $atime);

            var_dump(ssh2_scp_recv($ssh, $remote, $downloaded));
            var_dump(file_get_contents($downloaded) === $payload);

            ssh2_sftp_unlink($sftp, $remote);
            $mtime++;
            $atime++;
        }
    } finally {
        @unlink($local);
        @unlink($downloaded);
        @ssh2_sftp_unlink($sftp, $remote);
        ssh2_disconnect($ssh);
    }
});
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
