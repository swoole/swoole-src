--TEST--
ssh2_scp_recv() rejects a negative file size announced by the peer
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_truncated_scp();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

Co\run(function (): void {
    $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($session === false || !ssh2_auth_password(
        $session,
        TEST_SSH2_TRUNCATED_SCP_USER,
        TEST_SSH2_TRUNCATED_SCP_PASS,
    )) {
        throw new RuntimeException('Failed to connect to the truncated SCP fixture.');
    }

    $localFile = sys_get_temp_dir() . '/ssh2_scp_negative_size_' . uniqid();
    var_dump(ssh2_scp_recv($session, '/negative-size.txt', $localFile));
    var_dump(file_exists($localFile));

    ssh2_disconnect($session);
    echo "DONE\n";
});
?>
--EXPECTF--
Warning: ssh2_scp_recv(): Invalid remote file size in %s on line %d
bool(false)
bool(false)
DONE
