--TEST--
SSH2 SFTP handles are released with the session when they are unclosed, abandoned or closed late
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_writes_remote();
ssh2t_needs_native_audit();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';
require __DIR__ . '/ssh2_release_test.inc';

if (($argv[1] ?? null) !== 'child') {
    ssh2t_run_with_native_audit(__FILE__);
    exit;
}

function assertNativeBalanced(string $label, int $expectedSessions): void
{
    $counts = ssh2t_native_counters();
    if ($counts['live'] !== 0
        || $counts['allocations'] !== $counts['frees']
        || $counts['sessions'] !== $expectedSessions
        || $counts['session_frees'] !== $expectedSessions) {
        throw new RuntimeException("{$label} left native allocations behind: " . json_encode($counts));
    }
    echo "{$label}: balanced\n";
}

Co\run(function (): void {
    $stallPhase = 'off';

    // Relay the SSH fixture through a local proxy that can hold back the server's replies.
    $connect = static function (
        ?Swoole\Coroutine\Channel $stalled = null,
        ?Swoole\Coroutine\Channel $release = null
    ) use (&$stallPhase) {
        $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        $listener->bind('127.0.0.1', 0);
        $listener->listen();
        $port = $listener->getsockname()['port'];

        go(function () use ($listener, &$stallPhase, $stalled, $release): void {
            $downstream = $listener->accept();
            $listener->close();
            $upstream = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
            if (!$upstream->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT)) {
                throw new RuntimeException('Failed to connect the SSH proxy.');
            }

            $relay = static function ($source, $destination, bool $serverToClient) use (
                &$stallPhase,
                $stalled,
                $release
            ): void {
                try {
                    while (($data = $source->recv(4096)) !== false && $data !== '') {
                        if ($serverToClient) {
                            if ($stallPhase === 'await_reply') {
                                $stallPhase = 'await_next_request';
                            } elseif ($stallPhase === 'hold' || $stallPhase === 'stalled') {
                                $stallPhase = 'stalled';
                                if ($stalled !== null) {
                                    $stalled->push(true);
                                    $stalled = null;
                                }
                                if ($release !== null) {
                                    $release->pop(5);
                                    $release = null;
                                    $stallPhase = 'off';
                                } else {
                                    while ($stallPhase === 'stalled') {
                                        Co::sleep(0.05);
                                    }
                                }
                            }
                        } elseif ($stallPhase === 'await_next_request') {
                            $stallPhase = 'hold';
                        }
                        if ($destination->sendAll($data) !== strlen($data)) {
                            break;
                        }
                    }
                } finally {
                    $source->close();
                    $destination->close();
                }
            };
            go(static fn () => $relay($upstream, $downstream, true));
            $relay($downstream, $upstream, false);
        });

        $session = ssh2_connect('127.0.0.1', $port);
        if ($session === false || !ssh2t_auth($session)) {
            throw new RuntimeException('Failed to authenticate with the SSH fixture.');
        }
        return $session;
    };

    $base = ssh2t_tempnam();
    $dirPath = "{$base}-dir";
    $files = ["{$base}-1", "{$base}-2", "{$base}-3"];
    $sessions = 0;

    // 1. Handles still open when the SFTP resource is released.
    $session = $connect();
    $sessions++;
    $sftp = ssh2_sftp($session);
    $id = (int) $sftp;
    if (!ssh2_sftp_mkdir($sftp, $dirPath, 0700)) {
        throw new RuntimeException('Failed to create test directory.');
    }
    $streams = [];
    foreach ($files as $file) {
        $streams[] = fopen("ssh2.sftp://{$id}{$file}", 'wb');
    }
    $dir = opendir("ssh2.sftp://{$id}{$dirPath}");
    var_dump(!in_array(false, $streams, true) && $dir !== false);
    unset($sftp);
    ssh2_disconnect($session);
    unset($session);
    // The streams outlive the session, so closing them must only drop their PHP-side state.
    foreach ($streams as $stream) {
        fclose($stream);
    }
    closedir($dir);
    unset($stream, $streams, $dir);
    assertNativeBalanced('unclosed handles', $sessions);

    // 2. Handles still open when the session is disconnected, one of them closed normally first.
    $session = $connect();
    $sessions++;
    $sftp = ssh2_sftp($session);
    $id = (int) $sftp;
    $closed = fopen("ssh2.sftp://{$id}{$files[0]}", 'rb');
    $kept = fopen("ssh2.sftp://{$id}{$files[1]}", 'rb');
    $dir = opendir("ssh2.sftp://{$id}{$dirPath}");
    var_dump(fclose($closed));
    ssh2_disconnect($session);
    unset($session, $closed, $kept, $dir, $sftp);
    assertNativeBalanced('disconnected with open handles', $sessions);

    // 3. A delayed FXP_CLOSE reply abandons the session but the handle is still released.
    $session = $connect();
    $sessions++;
    $sftp = ssh2_sftp($session);
    $id = (int) $sftp;
    $stream = fopen("ssh2.sftp://{$id}{$files[2]}", 'rb');
    $dir = opendir("ssh2.sftp://{$id}{$dirPath}");
    $warnings = [];
    set_error_handler(static function (int $level, string $message) use (&$warnings): bool {
        $warnings[] = $message;
        return true;
    });
    ssh2_set_timeout($session, 0, 200000);
    $stallPhase = 'hold';
    fclose($stream);
    closedir($dir);
    $stallPhase = 'off';
    restore_error_handler();
    var_dump(count($warnings) >= 1 && str_contains($warnings[0], 'SFTP CLOSE not confirmed'));
    unset($stream, $dir, $sftp);
    ssh2_disconnect($session);
    unset($session);
    assertNativeBalanced('delayed close', $sessions);

    // 4. A handle opened on a session abandoned by an earlier timed-out request.
    $session = $connect();
    $sessions++;
    $sftp = ssh2_sftp($session);
    $id = (int) $sftp;
    $stream = fopen("ssh2.sftp://{$id}{$files[0]}", 'rb');
    ssh2_set_timeout($session, 0, 200000);
    $stallPhase = 'hold';
    var_dump(@ssh2_sftp_rename($sftp, $files[1], "{$base}-renamed"));
    $stallPhase = 'off';
    var_dump(@fopen("ssh2.sftp://{$id}{$files[1]}", 'rb'));
    @fclose($stream);
    unset($stream, $sftp);
    ssh2_disconnect($session);
    unset($session);
    assertNativeBalanced('abandoned session', $sessions);

    // 5. ssh2_sftp_scandir() timed out during READDIR after OPENDIR succeeded still releases its handle.
    $session = $connect();
    $sessions++;
    $sftp = ssh2_sftp($session);
    ssh2_set_timeout($session, 0, 200000);
    $stallPhase = 'await_reply';
    var_dump(@ssh2_sftp_scandir($sftp, $dirPath));
    $reached = $stallPhase === 'stalled';
    $stallPhase = 'off';
    if (!$reached) {
        throw new RuntimeException('Expected READDIR reply to stall after OPENDIR.');
    }
    unset($sftp);
    ssh2_disconnect($session);
    unset($session);
    assertNativeBalanced('scandir timeout', $sessions);

    // 6. ssh2_sftp_scandir() concurrently disconnected during READDIR releases its handle without UAF.
    $stalled = new Swoole\Coroutine\Channel(1);
    $release = new Swoole\Coroutine\Channel(1);
    $session = $connect($stalled, $release);
    $sessions++;
    $sftp = ssh2_sftp($session);
    ssh2_set_timeout($session, 5);
    $stallPhase = 'await_reply';
    var_dump(ssh2t_disconnect_during_wait(
        $session,
        $stalled,
        $release,
        static fn () => @ssh2_sftp_scandir($sftp, $dirPath)
    ));
    $stallPhase = 'off';
    unset($sftp, $session);
    assertNativeBalanced('scandir concurrent disconnect', $sessions);

    $cleanup = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($cleanup === false || !ssh2t_auth($cleanup)) {
        throw new RuntimeException('Failed to connect cleanup session.');
    }
    $sessions++;
    $cleanupSftp = ssh2_sftp($cleanup);
    foreach (array_merge($files, ["{$base}-renamed"]) as $file) {
        @ssh2_sftp_unlink($cleanupSftp, $file);
    }
    @ssh2_sftp_rmdir($cleanupSftp, $dirPath);
    unset($cleanupSftp);
    ssh2_disconnect($cleanup);
    unset($cleanup);
    assertNativeBalanced('cleanup', $sessions);
});
?>
--EXPECT--
bool(true)
unclosed handles: balanced
bool(true)
disconnected with open handles: balanced
bool(true)
delayed close: balanced
bool(false)
bool(false)
abandoned session: balanced
bool(false)
scandir timeout: balanced
bool(false)
scandir concurrent disconnect: balanced
cleanup: balanced
