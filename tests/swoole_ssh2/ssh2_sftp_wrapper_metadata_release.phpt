--TEST--
SSH2 SFTP metadata touch() releases its handle on close timeout and concurrent disconnect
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
    $runInterruptedTouch = static function (string $file, bool $disconnect): void {
        $phase = 'off';
        $passExchanges = 2;
        $stalled = new Swoole\Coroutine\Channel(1);
        $release = new Swoole\Coroutine\Channel(1);
        $proxyDone = new Swoole\Coroutine\Channel(1);

        $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        $listener->bind('127.0.0.1', 0);
        $listener->listen();
        $port = $listener->getsockname()['port'];

        go(function () use ($listener, &$phase, &$passExchanges, $stalled, $release, $proxyDone): void {
            $downstream = $listener->accept();
            $listener->close();
            $upstream = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
            if ($downstream === false || !$upstream->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT)) {
                $proxyDone->push(true);
                throw new RuntimeException('Failed to connect the SSH proxy.');
            }

            $relay = static function ($source, $destination, bool $serverToClient) use (
                &$phase,
                &$passExchanges,
                $stalled,
                $release
            ): void {
                try {
                    while (($data = $source->recv(4096)) !== false && $data !== '') {
                        if ($serverToClient) {
                            if ($phase === 'await_reply') {
                                $passExchanges--;
                                $phase = 'await_next_request';
                            } elseif ($phase === 'hold') {
                                $phase = 'stalled';
                                $stalled->push(true);
                                $release->pop(5);
                            }
                        } elseif ($phase === 'await_next_request') {
                            $phase = $passExchanges > 0 ? 'await_reply' : 'hold';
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

            $peerDone = new Swoole\Coroutine\Channel(1);
            go(static function () use ($relay, $upstream, $downstream, $peerDone): void {
                $relay($upstream, $downstream, true);
                $peerDone->push(true);
            });
            $relay($downstream, $upstream, false);
            $peerDone->pop();
            $proxyDone->push(true);
        });

        $session = ssh2_connect('127.0.0.1', $port);
        if ($session === false || !ssh2t_auth($session)) {
            $release->push(true);
            $proxyDone->pop(5);
            throw new RuntimeException('Failed to authenticate with the SSH fixture.');
        }
        $sftp = ssh2_sftp($session);
        $id = (int) $sftp;
        // Let SETSTAT (NO_SUCH_FILE) and OPEN (HANDLE) finish, then withhold the CLOSE reply.
        $phase = 'await_reply';

        if ($disconnect) {
            ssh2_set_timeout($session, 5);
            var_dump(ssh2t_disconnect_during_wait(
                $session,
                $stalled,
                $release,
                static fn () => @touch("ssh2.sftp://{$id}{$file}", 1000000000)
            ));
            unset($sftp, $session);
        } else {
            ssh2_set_timeout($session, 0, 200000);
            var_dump(@touch("ssh2.sftp://{$id}{$file}", 1000000000));
            $reached = $stalled->pop(0.01) === true;
            $release->push(true);
            unset($sftp);
            ssh2_disconnect($session);
            unset($session);
            if (!$reached) {
                $proxyDone->pop(5);
                throw new RuntimeException('Expected touch() CLOSE reply to stall.');
            }
        }

        if ($proxyDone->pop(5) !== true) {
            throw new RuntimeException('SSH proxy did not exit.');
        }
    };

    $base = ssh2t_tempnam();
    $files = ["{$base}-1", "{$base}-2"];
    $sessions = 0;

    $runInterruptedTouch($files[0], false);
    assertNativeBalanced('touch close timeout', ++$sessions);

    $runInterruptedTouch($files[1], true);
    assertNativeBalanced('touch close disconnect', ++$sessions);

    $cleanup = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($cleanup === false || !ssh2t_auth($cleanup)) {
        throw new RuntimeException('Failed to connect cleanup session.');
    }
    $cleanupSftp = ssh2_sftp($cleanup);
    foreach ($files as $file) {
        @ssh2_sftp_unlink($cleanupSftp, $file);
    }
    unset($cleanupSftp);
    ssh2_disconnect($cleanup);
    unset($cleanup);
    assertNativeBalanced('cleanup', ++$sessions);
});
?>
--EXPECT--
bool(false)
touch close timeout: balanced
bool(false)
touch close disconnect: balanced
cleanup: balanced
