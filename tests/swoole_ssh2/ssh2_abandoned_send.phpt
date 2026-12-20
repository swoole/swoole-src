--TEST--
SSH2 abandons and clears stuck partial outbound sends on channel, SCP and SFTP teardown
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_writes_remote();
ssh2t_needs_native_audit();
skip('socket_import_stream() is required', !function_exists('socket_import_stream'));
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

function shrinkSendBuffer($session): void
{
    $probe = ssh2_exec($session, 'true');
    if ($probe === false) {
        throw new RuntimeException('Failed to open probe channel.');
    }
    $socket = socket_import_stream($probe);
    if ($socket === false || !socket_set_option($socket, SOL_SOCKET, SO_SNDBUF, 4096)) {
        throw new RuntimeException('Failed to shrink SSH send buffer.');
    }
    unset($socket);
    fclose($probe);
}

function execOutput($session, string $marker): string|false
{
    $channel = ssh2_exec($session, "printf {$marker}");
    if ($channel === false) {
        return false;
    }
    $output = stream_get_contents($channel);
    fclose($channel);
    return $output;
}

Co\run(function (): void {
    $stallWrites = false;
    $stallDelay = 0.0;
    $stallAfterBytes = 0;
    $dropConn = false;
    $stalled = false;

    $connect = static function () use (&$stallWrites, &$stallDelay, &$stallAfterBytes, &$dropConn, &$stalled): array {
        $stallWrites = false;
        $stallDelay = 0.0;
        $stallAfterBytes = 0;
        $dropConn = false;
        $stalled = false;

        $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        $listener->setOption(SOL_SOCKET, SO_RCVBUF, 4096);
        $listener->bind('127.0.0.1', 0);
        $listener->listen();
        $port = $listener->getsockname()['port'];
        $proxyDone = new Swoole\Coroutine\Channel(1);

        go(function () use ($listener, $proxyDone, &$stallWrites, &$stallDelay, &$stallAfterBytes, &$dropConn, &$stalled): void {
            $downstream = $listener->accept();
            $listener->close();
            $upstream = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
            if ($downstream === false || !$upstream->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT)) {
                $proxyDone->push(true);
                throw new RuntimeException('Failed to connect the SSH proxy.');
            }

            $c2sBytes = 0;
            $relay = static function ($source, $destination, bool $clientToServer) use (
                &$stallWrites,
                &$stallDelay,
                &$stallAfterBytes,
                &$dropConn,
                &$stalled,
                &$c2sBytes,
            ): void {
                try {
                    while (true) {
                        if ($dropConn) {
                            break;
                        }
                        if ($clientToServer && $stallDelay > 0 && $stallAfterBytes === 0) {
                            $delay = $stallDelay;
                            $stallDelay = 0.0;
                            $stalled = true;
                            Co::sleep($delay);
                        }
                        while ($clientToServer && $stallWrites && !$dropConn) {
                            $stalled = true;
                            Co::sleep(0.02);
                        }
                        if ($dropConn) {
                            break;
                        }
                        $data = $source->recv(4096);
                        if ($data === false || $data === '' || $destination->sendAll($data) !== strlen($data)) {
                            break;
                        }
                        if ($clientToServer && $stallAfterBytes > 0) {
                            $c2sBytes += strlen($data);
                            if ($c2sBytes >= $stallAfterBytes) {
                                $stallAfterBytes = 0;
                                if ($stallDelay === 0.0) {
                                    $stallWrites = true;
                                }
                            }
                        }
                    }
                } finally {
                    $source->close();
                    $destination->close();
                }
            };

            $peerDone = new Swoole\Coroutine\Channel(1);
            go(static function () use ($relay, $upstream, $downstream, $peerDone): void {
                $relay($upstream, $downstream, false);
                $peerDone->push(true);
            });
            $relay($downstream, $upstream, true);
            $peerDone->pop();
            $proxyDone->push(true);
        });

        $session = ssh2_connect('127.0.0.1', $port);
        if ($session === false || !ssh2t_auth($session)) {
            $dropConn = true;
            $proxyDone->pop();
            throw new RuntimeException('Failed to authenticate with the SSH fixture.');
        }
        shrinkSendBuffer($session);
        return [$session, $proxyDone];
    };

    $finish = static function ($proxyDone) use (&$stallWrites): void {
        $stallWrites = false;
        if ($proxyDone->pop(5) !== true) {
            throw new RuntimeException('SSH proxy did not exit.');
        }
    };

    $body = str_repeat('A', 262144);
    $base = ssh2t_tempnam();
    $scpLocal = sys_get_temp_dir() . '/php-ssh2-abandoned-send-' . uniqid('', true);
    $scpRemote = "{$base}-scp-out";
    $sftpFile = "{$base}-sftp-file";
    file_put_contents($scpLocal, $body);
    $sessions = 0;

    try {
        // 1. Abandoned channel writes: fclose() first (resumed/stalled) or ssh2_disconnect() first.
        $channelCases = [
            [true, true, false, 'blocking fclose resumed'],
            [false, true, false, 'nonblocking fclose resumed'],
            [true, false, false, 'blocking fclose stalled'],
            [true, true, true, 'blocking disconnect'],
            [false, true, true, 'nonblocking disconnect'],
        ];
        foreach ($channelCases as [$blocking, $resumeBeforeClose, $disconnectFirst, $label]) {
            [$session, $proxyDone] = $connect();
            $sessions++;
            $channel = ssh2_exec($session, 'cat >/dev/null');
            stream_set_blocking($channel, $blocking);
            ssh2_set_timeout($session, 0, 250000);

            $stallWrites = true;
            $written = fwrite($channel, $body);
            if ($blocking ? ($written !== false) : ($written !== 0)) {
                throw new RuntimeException("{$label}: expected partial/stalled write, got " . var_export($written, true));
            }
            if ($resumeBeforeClose) {
                $stallWrites = false;
                Co::sleep(0.05);
            }

            $started = microtime(true);
            $next = false;
            if ($disconnectFirst) {
                ssh2_disconnect($session);
                fclose($channel);
            } else {
                fclose($channel);
                $stallWrites = false;
                $next = @ssh2_exec($session, 'printf nope');
                ssh2_disconnect($session);
            }
            unset($channel, $session);
            $finish($proxyDone);

            if ($next !== false || (microtime(true) - $started) >= 0.8) {
                throw new RuntimeException("{$label}: unexpected reuse or slow teardown");
            }
            assertNativeBalanced($label, $sessions);
        }

        // 2. Peer disconnect after partial channel write, followed by retry (SOCKET_SEND) + fclose().
        [$session, $proxyDone] = $connect();
        $sessions++;
        $channel = ssh2_exec($session, 'cat >/dev/null');
        ssh2_set_timeout($session, 0, 250000);

        $stallWrites = true;
        $first = fwrite($channel, $body);
        $dropConn = true;
        if ($proxyDone->pop(5) !== true) {
            throw new RuntimeException('peer reset retry: SSH proxy did not close.');
        }
        $retry = fwrite($channel, $body);
        $started = microtime(true);
        fclose($channel);
        ssh2_disconnect($session);
        unset($channel, $session);

        if ($first !== false || $retry !== false || (microtime(true) - $started) >= 0.8) {
            throw new RuntimeException('peer reset retry failed or stalled');
        }
        assertNativeBalanced('peer reset retry', $sessions);

        // 3. Stalled channel write that recovers leaves the session reusable.
        [$session, $proxyDone] = $connect();
        $sessions++;
        $channel = ssh2_exec($session, 'cat >/dev/null');
        ssh2_set_timeout($session, 2);

        $stallDelay = 0.15;
        $written = fwrite($channel, $body);
        fclose($channel);
        $output = execOutput($session, 'channel-reused');
        ssh2_disconnect($session);
        unset($channel, $session);
        $finish($proxyDone);

        if ($written !== strlen($body) || !$stalled || $output !== 'channel-reused') {
            throw new RuntimeException('recovered channel write failed reuse check');
        }
        assertNativeBalanced('channel write recovery', $sessions);

        // 4. SCP mid-upload outbound stall abandons cleanly; brief stall recovers and reuses session.
        [$session, $proxyDone] = $connect();
        $sessions++;
        ssh2_set_timeout($session, 0, 250000);
        $stallAfterBytes = 10000;
        $ok = @ssh2_scp_send($session, $scpLocal, $scpRemote);
        $stallWrites = false;
        Co::sleep(0.05);
        $started = microtime(true);
        $next = @ssh2_exec($session, 'printf nope');
        ssh2_disconnect($session);
        unset($session);
        $finish($proxyDone);

        if ($ok !== false || $next !== false || (microtime(true) - $started) >= 0.8) {
            throw new RuntimeException('stalled scp upload did not abandon cleanly');
        }
        assertNativeBalanced('scp outbound stall', $sessions);

        [$session, $proxyDone] = $connect();
        $sessions++;
        ssh2_set_timeout($session, 3);
        $stallAfterBytes = 10000;
        $stallDelay = 0.15;
        $ok = ssh2_scp_send($session, $scpLocal, $scpRemote);
        $output = execOutput($session, 'scp-reused');
        $sftp = ssh2_sftp($session);
        $stat = $sftp !== false ? ssh2_sftp_stat($sftp, $scpRemote) : false;
        unset($sftp);
        ssh2_disconnect($session);
        unset($session);
        $finish($proxyDone);

        if ($ok !== true || !$stalled || $output !== 'scp-reused' || ($stat['size'] ?? null) !== strlen($body)) {
            throw new RuntimeException('recovered scp upload failed reuse check');
        }
        assertNativeBalanced('scp write recovery', $sessions);

        // 5. SFTP outbound write timeout, concurrent disconnect, rename outbound timeout, and protocol-error recovery.
        [$session, $proxyDone] = $connect();
        $sessions++;
        $sftp = ssh2_sftp($session);
        $id = (int) $sftp;
        $stream = fopen("ssh2.sftp://{$id}{$sftpFile}", 'wb');
        ssh2_set_timeout($session, 0, 250000);
        $stallWrites = true;
        $written = @fwrite($stream, $body);
        $stallWrites = false;
        $started = microtime(true);
        @fclose($stream);
        unset($stream, $sftp);
        ssh2_disconnect($session);
        unset($session);
        $finish($proxyDone);

        if ($written !== false || (microtime(true) - $started) >= 0.8) {
            throw new RuntimeException('sftp write stall did not free cleanly');
        }
        assertNativeBalanced('sftp write stall', $sessions);

        [$session, $proxyDone] = $connect();
        $sessions++;
        $sftp = ssh2_sftp($session);
        $id = (int) $sftp;
        $stream = fopen("ssh2.sftp://{$id}{$sftpFile}", 'wb');
        ssh2_set_timeout($session, 5);
        $stallWrites = true;
        $disconnectElapsed = null;
        $done = new Swoole\Coroutine\Channel(1);
        go(function () use ($session, &$stallWrites, &$disconnectElapsed, $done): void {
            Co::sleep(0.15);
            $started = microtime(true);
            ssh2_disconnect($session);
            $disconnectElapsed = microtime(true) - $started;
            $stallWrites = false;
            $done->push(true);
        });
        $written = @fwrite($stream, $body);
        $done->pop();
        @fclose($stream);
        unset($stream, $sftp, $session);
        $finish($proxyDone);

        if ($written !== false || $disconnectElapsed === null || $disconnectElapsed >= 0.8) {
            throw new RuntimeException('sftp write concurrent disconnect stalled');
        }
        assertNativeBalanced('sftp write concurrent disconnect', $sessions);

        [$session, $proxyDone] = $connect();
        $sessions++;
        $sftp = ssh2_sftp($session);
        ssh2_set_timeout($session, 0, 250000);
        $longPath = "{$base}-" . str_repeat('x', 16000);
        $stallWrites = true;
        $renamed = @ssh2_sftp_rename($sftp, $longPath, "{$longPath}-2");
        $stallWrites = false;
        $started = microtime(true);
        unset($sftp);
        ssh2_disconnect($session);
        unset($session);
        $finish($proxyDone);

        if ($renamed !== false || (microtime(true) - $started) >= 0.8) {
            throw new RuntimeException('sftp rename outbound stall did not free cleanly');
        }
        assertNativeBalanced('sftp rename outbound stall', $sessions);

        [$session, $proxyDone] = $connect();
        $sessions++;
        $sftp = ssh2_sftp($session);
        ssh2_set_timeout($session, 3);
        $longPath = "{$base}-missing-" . str_repeat('x', 16000);
        $stallDelay = 0.15;
        $renamed = @ssh2_sftp_rename($sftp, $longPath, "{$longPath}-2");
        $output = execOutput($session, 'sftp-reused');
        @ssh2_sftp_unlink($sftp, $scpRemote);
        @ssh2_sftp_unlink($sftp, $sftpFile);
        unset($sftp);
        ssh2_disconnect($session);
        unset($session);
        $finish($proxyDone);

        if ($renamed !== false || !$stalled || $output !== 'sftp-reused') {
            throw new RuntimeException('sftp protocol error after outbound stall broke session reuse');
        }
        assertNativeBalanced('sftp protocol error recovery', $sessions);
    } finally {
        if (is_file($scpLocal)) {
            @unlink($scpLocal);
        }
    }
});
?>
--EXPECT--
blocking fclose resumed: balanced
nonblocking fclose resumed: balanced
blocking fclose stalled: balanced
blocking disconnect: balanced
nonblocking disconnect: balanced
peer reset retry: balanced
channel write recovery: balanced
scp outbound stall: balanced
scp write recovery: balanced
sftp write stall: balanced
sftp write concurrent disconnect: balanced
sftp rename outbound stall: balanced
sftp protocol error recovery: balanced
