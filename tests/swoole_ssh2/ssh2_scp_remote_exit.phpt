--TEST--
ssh2_scp_recv() and ssh2_scp_send() handle remote errors, early exit, timeouts, and disconnect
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
        throw new RuntimeException('Failed to connect to the SCP fixture.');
    }

    $dir = sys_get_temp_dir() . '/ssh2_scp_remote_exit_' . uniqid('', true);
    if (!mkdir($dir, 0700)) {
        throw new RuntimeException('Failed to create temporary directory.');
    }

    try {
        $changedFile = "{$dir}/changed.txt";
        var_dump(ssh2_scp_recv($session, '/changed.txt', $changedFile));

        $smallFile = "{$dir}/small.bin";
        file_put_contents($smallFile, '0123456789');
        var_dump(ssh2_scp_send($session, $smallFile, '/full.bin'));

        // Larger than OpenSSH's 2 MiB channel window so the write must wait for window space.
        $uploadFile = "{$dir}/upload.bin";
        file_put_contents($uploadFile, str_repeat('a', 4 * 1024 * 1024));

        ssh2_set_timeout($session, 5);
        var_dump(ssh2_scp_send($session, $uploadFile, '/upload.bin'));

        $events = [];
        $stallDone = new Swoole\Coroutine\Channel(1);
        Swoole\Coroutine::create(function () use (&$events, $stallDone): void {
            Swoole\Coroutine::sleep(0.1);
            $events[] = 'sibling';
            $stallDone->push(true);
        });
        ssh2_set_timeout($session, 1);
        var_dump(ssh2_scp_send($session, $uploadFile, '/stall.bin'));
        $events[] = 'stall_returned';
        $stallDone->pop();
        var_dump($events);
        ssh2_set_timeout($session, 0);

        $disconnectSession = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
        if ($disconnectSession === false || !ssh2_auth_password(
            $disconnectSession,
            TEST_SSH2_TRUNCATED_SCP_USER,
            TEST_SSH2_TRUNCATED_SCP_PASS,
        )) {
            throw new RuntimeException('Failed to connect for disconnect test.');
        }

        $disconnectDone = new Swoole\Coroutine\Channel(1);
        Swoole\Coroutine::create(function () use ($disconnectSession, $disconnectDone): void {
            Swoole\Coroutine::sleep(0.4);
            ssh2_disconnect($disconnectSession);
            $disconnectDone->push(true);
        });
        var_dump(ssh2_scp_send($disconnectSession, $smallFile, '/status-stall.bin'));
        $disconnectDone->pop();

        ssh2_disconnect($session);
    } finally {
        foreach (glob("{$dir}/*") ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($dir);
    }
});
?>
--EXPECTF--
Warning: ssh2_scp_recv(): scp: /changed.txt: Broken pipe in %s on line %d
bool(false)

Warning: ssh2_scp_send(): scp: /full.bin: No space left on device in %s on line %d
bool(false)

Warning: ssh2_scp_send(): The channel has been closed in %s on line %d
bool(false)

Warning: ssh2_scp_send(): Operation timed out in %s on line %d
bool(false)
array(2) {
  [0]=>
  string(7) "sibling"
  [1]=>
  string(14) "stall_returned"
}

Warning: ssh2_scp_send(): Error waiting for remote confirmation in %s on line %d
bool(false)
