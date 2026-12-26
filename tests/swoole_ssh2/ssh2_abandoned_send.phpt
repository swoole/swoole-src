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
    $replyDelay = 0.0;
    $dropConn = false;
    $stalled = false;

    $connect = static function () use (
        &$stallWrites,
        &$stallDelay,
        &$stallAfterBytes,
        &$replyDelay,
        &$dropConn,
        &$stalled,
    ): array {
        $stallWrites = false;
        $stallDelay = 0.0;
        $stallAfterBytes = 0;
        $replyDelay = 0.0;
        $dropConn = false;
        $stalled = false;

        $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        $listener->setOption(SOL_SOCKET, SO_RCVBUF, 4096);
        $listener->bind('127.0.0.1', 0);
        $listener->listen();
        $port = $listener->getsockname()['port'];
        $proxyDone = new Swoole\Coroutine\Channel(1);

        go(function () use (
            $listener,
            $proxyDone,
            &$stallWrites,
            &$stallDelay,
            &$stallAfterBytes,
            &$replyDelay,
            &$dropConn,
            &$stalled,
        ): void {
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
                &$replyDelay,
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
                        if ($data === false || $data === '') {
                            break;
                        }
                        if (!$clientToServer && $replyDelay > 0) {
                            $delay = $replyDelay;
                            $replyDelay = 0.0;
                            Co::sleep($delay);
                            if ($dropConn) {
                                break;
                            }
                        }
                        if ($destination->sendAll($data) !== strlen($data)) {
                            break;
                        }
                        if ($clientToServer && $stallAfterBytes > 0) {
                            $c2sBytes += strlen($data);
                            if ($c2sBytes >= $stallAfterBytes) {
                                $stallAfterBytes = 0;
                                $c2sBytes = 0;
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

    $finish = static function ($proxyDone) use (&$stallWrites, &$replyDelay): void {
        $stallWrites = false;
        $replyDelay = 0.0;
        if ($proxyDone->pop(5) !== true) {
            throw new RuntimeException('SSH proxy did not exit.');
        }
    };

    $body = str_repeat('A', 262144);
    $digestBody = substr(str_repeat(implode('', range('a', 'z')), 10100), 0, 262144);
    $base = ssh2t_tempnam();
    $scpLocal = sys_get_temp_dir() . '/php-ssh2-abandoned-send-' . uniqid('', true);
    $scpRemote = "{$base}-scp-out";
    $sftpFile = "{$base}-sftp-file";
    file_put_contents($scpLocal, $body);
    $sessions = 0;

    $retryWrite = static function ($channel, string $payload, int $offset): bool {
        for ($attempts = 0; $offset < strlen($payload) && $attempts < 500; $attempts++) {
            $written = fwrite($channel, substr($payload, $offset));
            if ($written === false) {
                break;
            }
            if ($written === 0) {
                Co::sleep(0.01);
            }
            $offset += $written;
        }
        return $offset === strlen($payload);
    };

    $readDigest = static function ($session, $channel): string|false {
        stream_set_blocking($channel, true);
        ssh2_set_timeout($session, 5);
        if (!ssh2_send_eof($channel)) {
            return false;
        }
        return stream_get_contents($channel);
    };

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

        // 6. Closing another channel while channel A owns a pending send preserves A's write and drains before reopen.
        [$session, $proxyDone] = $connect();
        $sessions++;
        $channelA = ssh2_exec($session, 'exec md5sum');
        $channelB = ssh2_exec($session, 'cat >/dev/null');
        stream_set_blocking($channelA, false);
        ssh2_set_timeout($session, 0, 250000);

        $stallWrites = true;
        $offset = fwrite($channelA, $digestBody);
        if (!is_int($offset) || $offset >= strlen($digestBody)) {
            throw new RuntimeException('cross-channel close recovery: expected partial/stalled write on A');
        }
        $stallWrites = false;
        Co::sleep(0.05);

        if (fflush($channelB) !== false) {
            throw new RuntimeException('cross-channel close recovery: expected fflush(B) to fail during pending send');
        }
        $started = microtime(true);
        fclose($channelB);
        $closeElapsed = microtime(true) - $started;

        $reopenStarted = microtime(true);
        $blockedOpen = @ssh2_exec($session, 'printf blocked');
        $blockedElapsed = microtime(true) - $reopenStarted;

        $recovered = $retryWrite($channelA, $digestBody, $offset);
        $reopened = execOutput($session, 'reopen-while-a-live');
        $digest = $readDigest($session, $channelA);
        fclose($channelA);
        ssh2_disconnect($session);
        unset($channelA, $channelB, $session);
        $finish($proxyDone);

        if ($closeElapsed >= 0.8 || $blockedOpen !== false || $blockedElapsed >= 0.8 || !$recovered || $reopened !== 'reopen-while-a-live' || $digest !== md5($digestBody) . "  -\n") {
            throw new RuntimeException('cross-channel close recovery failed: ' . json_encode([
                'closeElapsed' => $closeElapsed,
                'blockedOpen' => $blockedOpen,
                'blockedElapsed' => $blockedElapsed,
                'recovered' => $recovered,
                'reopened' => $reopened,
                'digest' => $digest,
            ]));
        }
        assertNativeBalanced('cross-channel close recovery', $sessions);

        // 7. Closing another channel while A owns a pending send, then abandoning A or disconnecting before/during drain.
        foreach ([false, true] as $disconnectWithQueued) {
            $label = $disconnectWithQueued ? 'cross-channel disconnect queued' : 'cross-channel close then abandon';
            [$session, $proxyDone] = $connect();
            $sessions++;
            $channelA = ssh2_exec($session, 'cat >/dev/null');
            $channelB = ssh2_exec($session, 'cat >/dev/null');
            $sftp = $disconnectWithQueued ? ssh2_sftp($session) : null;
            stream_set_blocking($channelA, false);
            ssh2_set_timeout($session, 0, 250000);

            $stallWrites = true;
            $written = fwrite($channelA, $body);
            if ($written !== 0) {
                throw new RuntimeException("{$label}: expected nonblocking write to return 0, got " . var_export($written, true));
            }
            $stallWrites = false;
            Co::sleep(0.05);

            $started = microtime(true);
            fclose($channelB);
            unset($sftp);
            if ($disconnectWithQueued) {
                ssh2_disconnect($session);
                fclose($channelA);
            } else {
                fclose($channelA);
                ssh2_disconnect($session);
            }
            unset($channelA, $channelB, $session);
            $finish($proxyDone);

            if ((microtime(true) - $started) >= 0.8) {
                throw new RuntimeException("{$label}: slow teardown");
            }
            assertNativeBalanced($label, $sessions);
        }

        [$session, $proxyDone] = $connect();
        $sessions++;
        $channelA = ssh2_exec($session, 'cat >/dev/null');
        $channelB = ssh2_exec($session, 'cat >/dev/null');
        stream_set_blocking($channelA, false);
        ssh2_set_timeout($session, 2);

        $stallWrites = true;
        $offset = fwrite($channelA, $body);
        if (!is_int($offset) || $offset >= strlen($body)) {
            throw new RuntimeException('cross-channel disconnect during drain: expected partial/stalled write on A');
        }
        $stallWrites = false;
        Co::sleep(0.05);

        fclose($channelB);
        if (!$retryWrite($channelA, $body, $offset)) {
            throw new RuntimeException('cross-channel disconnect during drain: failed to recover A');
        }
        $drainDone = new Swoole\Coroutine\Channel(1);
        $drainFinished = false;
        $drainExec = null;
        go(function () use ($session, &$drainExec, &$drainFinished, $drainDone): void {
            $drainExec = @ssh2_exec($session, 'printf after-disconnect');
            $drainFinished = true;
            $drainDone->push(true);
        });
        if ($drainFinished) {
            throw new RuntimeException('cross-channel disconnect during drain: drain did not suspend');
        }
        $started = microtime(true);
        ssh2_disconnect($session);
        $disconnectElapsed = microtime(true) - $started;
        $drainDone->pop();
        fclose($channelA);
        unset($channelA, $channelB, $session);
        $finish($proxyDone);

        if ($drainExec !== false || $disconnectElapsed >= 0.8) {
            throw new RuntimeException('cross-channel disconnect during drain failed: ' . json_encode([
                'drainExec' => $drainExec,
                'disconnectElapsed' => $disconnectElapsed,
            ]));
        }
        assertNativeBalanced('cross-channel disconnect during drain', $sessions);

        // 8. Closing an SFTP stream while A owns a pending send (releasing parent during drain) and during an inbound wait.
        [$session, $proxyDone] = $connect();
        $sessions++;
        $channelA = ssh2_exec($session, 'exec md5sum');
        $sftp = ssh2_sftp($session);
        $id = (int) $sftp;
        $sftpStream = fopen("ssh2.sftp://{$id}{$sftpFile}", 'wb');
        if ($sftpStream === false || stream_filter_append($sftpStream, 'convert.base64-encode', STREAM_FILTER_WRITE) === false) {
            throw new RuntimeException('cross-channel sftp close: failed to open filtered SFTP stream');
        }
        if (fwrite($sftpStream, 'a') !== 1) {
            throw new RuntimeException('cross-channel sftp close: failed to buffer byte in write filter');
        }
        stream_set_blocking($channelA, false);
        ssh2_set_timeout($session, 0, 250000);

        $stallWrites = true;
        $offset = fwrite($channelA, $digestBody);
        if (!is_int($offset) || $offset >= strlen($digestBody)) {
            throw new RuntimeException('cross-channel sftp close: expected partial/stalled write on A');
        }
        $stallWrites = false;
        Co::sleep(0.05);

        $warnings = [];
        set_error_handler(static function (int $errno, string $errstr) use (&$warnings): bool {
            $warnings[] = $errstr;
            return true;
        });
        $started = microtime(true);
        fclose($sftpStream);
        unset($sftpStream);
        $closeElapsed = microtime(true) - $started;
        restore_error_handler();

        $recovered = $retryWrite($channelA, $digestBody, $offset);
        ssh2_set_timeout($session, 5);
        $reopenDone = new Swoole\Coroutine\Channel(1);
        $reopenFinished = false;
        $reopened = false;
        go(function () use ($session, &$reopened, &$reopenFinished, $reopenDone): void {
            $reopened = execOutput($session, 'sftp-reopen-while-a-live');
            $reopenFinished = true;
            $reopenDone->push(true);
        });
        if ($reopenFinished) {
            throw new RuntimeException('cross-channel sftp close: drain did not suspend before parent release');
        }
        unset($sftp);
        if ($reopenFinished) {
            throw new RuntimeException('cross-channel sftp close: parent release ran synchronously over active drain');
        }
        $reopenDone->pop();

        $sftp2 = ssh2_sftp($session);
        $id2 = (int) $sftp2;
        $boundStream = fopen("ssh2.sftp://{$id2}{$sftpFile}", 'wb');
        $reader = ssh2_exec($session, 'sleep 0.15; printf reader-done');
        if ($boundStream === false || $reader === false || stream_filter_append($boundStream, 'convert.base64-encode', STREAM_FILTER_WRITE) === false || fwrite($boundStream, 'b') !== 1) {
            throw new RuntimeException('cross-channel sftp close: failed to set up bound-socket SFTP close');
        }
        $readerOutput = false;
        $readerFinished = false;
        $readerDone = new Swoole\Coroutine\Channel(1);
        go(function () use ($reader, &$readerOutput, &$readerFinished, $readerDone): void {
            $readerOutput = stream_get_contents($reader);
            $readerFinished = true;
            $readerDone->push(true);
        });
        if ($readerFinished) {
            throw new RuntimeException('cross-channel sftp close: reader did not suspend before SFTP close');
        }
        $boundWarnings = [];
        set_error_handler(static function (int $errno, string $errstr) use (&$boundWarnings): bool {
            $boundWarnings[] = $errstr;
            return true;
        });
        fclose($boundStream);
        unset($boundStream);
        restore_error_handler();
        if ($readerFinished) {
            throw new RuntimeException('cross-channel sftp close: SFTP close did not defer while reader owned socket');
        }
        $readerDone->pop();
        fclose($reader);
        $afterBound = execOutput($session, 'after-bound-sftp-close');
        @ssh2_sftp_unlink($sftp2, $sftpFile);
        unset($sftp2);

        $digest = $readDigest($session, $channelA);
        fclose($channelA);
        ssh2_disconnect($session);
        unset($channelA, $reader, $session);
        $finish($proxyDone);

        $hasCloseWarning = static function (array $list): bool {
            foreach ($list as $warning) {
                if (str_contains($warning, 'SFTP CLOSE not confirmed')) {
                    return true;
                }
            }
            return false;
        };
        if ($closeElapsed >= 0.8 || !$hasCloseWarning($warnings) || !$hasCloseWarning($boundWarnings) || !$recovered || $reopened !== 'sftp-reopen-while-a-live' || $readerOutput !== 'reader-done' || $afterBound !== 'after-bound-sftp-close' || $digest !== md5($digestBody) . "  -\n") {
            throw new RuntimeException('cross-channel sftp close recovery failed: ' . json_encode([
                'closeElapsed' => $closeElapsed,
                'warnings' => $warnings,
                'boundWarnings' => $boundWarnings,
                'recovered' => $recovered,
                'reopened' => $reopened,
                'readerOutput' => $readerOutput,
                'afterBound' => $afterBound,
                'digest' => $digest,
            ]));
        }
        assertNativeBalanced('cross-channel sftp close recovery', $sessions);

        // 9. Full send buffer release prechecks (deferred drain, direct close, cancel, disconnect) and inbound wait.
        $digestPart1 = substr($digestBody, 0, 8192);
        $digestPart2 = substr($digestBody, 8192);
        $fillSendBuffer = function ($channelA, string $payload, int &$offset, string $label) use (&$stallWrites): void {
            // Park the proxy in its stall loop first, then fill the send buffer past POLLOUT without EAGAIN.
            $stallWrites = true;
            $chunk = substr($payload, $offset, 256);
            $n = fwrite($channelA, $chunk);
            if ($n !== strlen($chunk)) {
                throw new RuntimeException("{$label}: failed to park proxy on initial chunk");
            }
            $offset += $n;
            Co::sleep(0.03);

            for ($step = 0; $step < 200; $step++) {
                $chunk = substr($payload, $offset, 256);
                $n = fwrite($channelA, $chunk);
                if ($n !== strlen($chunk)) {
                    throw new RuntimeException("{$label}: unexpected partial write before POLLOUT dropped: " . var_export($n, true));
                }
                $offset += $n;
                $r = $e = [];
                $w = [$channelA];
                if (stream_select($r, $w, $e, 0, 0) === 0) {
                    // Wait past Linux's 40 ms delayed ACK so downstream's receive window is saturated too.
                    Co::sleep(0.06);
                    $r = $e = [];
                    $w = [$channelA];
                    if (stream_select($r, $w, $e, 0, 0) === 0) {
                        return;
                    }
                }
            }
            throw new RuntimeException("{$label}: send buffer never dropped POLLOUT");
        };

        // 9a. Deferred release on a full send buffer fails promptly, blocks interleaved nonblocking writes, and recovers.
        [$session, $proxyDone] = $connect();
        $sessions++;
        $channelA = ssh2_exec($session, 'exec md5sum');
        $channelB = ssh2_exec($session, 'cat >/dev/null');
        stream_set_blocking($channelA, false);
        stream_set_timeout($channelB, 0, 150000);
        ssh2_set_timeout($session, 5);

        $stallWrites = true;
        $offset = fwrite($channelA, $digestPart1);
        if (!is_int($offset) || $offset >= strlen($digestPart1)) {
            throw new RuntimeException('deferred release full buffer: expected partial/stalled write on A');
        }
        $stallWrites = false;
        Co::sleep(0.05);

        fclose($channelB);
        if (!$retryWrite($channelA, $digestPart1, $offset)) {
            throw new RuntimeException('deferred release full buffer: failed to finish first part on A');
        }

        $part2Offset = 0;
        $fillSendBuffer($channelA, $digestPart2, $part2Offset, 'deferred release full buffer');

        // B's 150 ms write-readiness wait must fail without entering libssh2 or waiting for the 5 s session timeout.
        $blockedDone = new Swoole\Coroutine\Channel(1);
        $blockedOpen = null;
        $blockedElapsed = 0.0;
        $blockedFinished = false;
        go(function () use ($session, &$blockedOpen, &$blockedElapsed, &$blockedFinished, $blockedDone): void {
            $started = microtime(true);
            $blockedOpen = @ssh2_exec($session, 'printf blocked-by-full-buffer');
            $blockedElapsed = microtime(true) - $started;
            $blockedFinished = true;
            $blockedDone->push(true);
        });
        if ($blockedFinished) {
            throw new RuntimeException('deferred release full buffer: expected open to suspend in write-readiness wait');
        }
        $interleavedWrite = fwrite($channelA, substr($digestPart2, $part2Offset, 16));
        $blockedDone->pop();

        $stallWrites = false;
        $part2Written = $retryWrite($channelA, $digestPart2, $part2Offset);
        $recoveredExec = execOutput($session, 'after-full-buffer-drain');
        $digest = $readDigest($session, $channelA);
        fclose($channelA);
        ssh2_disconnect($session);
        unset($channelA, $channelB, $session);
        $finish($proxyDone);

        if ($interleavedWrite !== 0 || $blockedOpen !== false || $blockedElapsed >= 0.8 || !$part2Written || $recoveredExec !== 'after-full-buffer-drain' || $digest !== md5($digestBody) . "  -\n") {
            throw new RuntimeException('deferred release full buffer recovery failed: ' . json_encode([
                'interleavedWrite' => $interleavedWrite,
                'blockedOpen' => $blockedOpen,
                'blockedElapsed' => $blockedElapsed,
                'part2Written' => $part2Written,
                'recoveredExec' => $recoveredExec,
                'digest' => $digest,
            ]));
        }
        assertNativeBalanced('deferred release full buffer recovery', $sessions);

        // 9b. Direct fclose(B) on a full send buffer defers before entering libssh2 and later drains cleanly on another coroutine.
        [$session, $proxyDone] = $connect();
        $sessions++;
        $channelA = ssh2_exec($session, 'exec md5sum');
        $channelB = ssh2_exec($session, 'cat >/dev/null');
        stream_set_blocking($channelA, false);
        stream_set_timeout($channelB, 0, 150000);
        ssh2_set_timeout($session, 5);

        $part2Offset = 0;
        $fillSendBuffer($channelA, $digestBody, $part2Offset, 'direct close full buffer');

        $closeStarted = microtime(true);
        fclose($channelB);
        $closeElapsed = microtime(true) - $closeStarted;

        $stallWrites = false;
        $allWritten = $retryWrite($channelA, $digestBody, $part2Offset);
        $reopenDone = new Swoole\Coroutine\Channel(1);
        go(function () use ($session, $reopenDone): void {
            $reopenDone->push(execOutput($session, 'after-direct-full-buffer-close'));
        });
        $recoveredExec = $reopenDone->pop();
        $digest = $readDigest($session, $channelA);
        fclose($channelA);
        ssh2_disconnect($session);
        unset($channelA, $channelB, $session);
        $finish($proxyDone);

        if ($closeElapsed >= 0.8 || !$allWritten || $recoveredExec !== 'after-direct-full-buffer-close' || $digest !== md5($digestBody) . "  -\n") {
            throw new RuntimeException('direct close full buffer recovery failed: ' . json_encode([
                'closeElapsed' => $closeElapsed,
                'allWritten' => $allWritten,
                'recoveredExec' => $recoveredExec,
                'digest' => $digest,
            ]));
        }
        assertNativeBalanced('direct close full buffer recovery', $sessions);

        // 9c. Cancelling a full-buffer deferred drain preserves session reuse; disconnecting with B queued on a full buffer finishes promptly.
        foreach (['cancel', 'disconnect'] as $mode) {
            $label = "deferred release full buffer {$mode}";
            [$session, $proxyDone] = $connect();
            $sessions++;
            $channelA = ssh2_exec($session, 'exec md5sum');
            $channelB = ssh2_exec($session, 'cat >/dev/null');
            stream_set_blocking($channelA, false);
            stream_set_timeout($channelB, 0, 150000);
            ssh2_set_timeout($session, $mode === 'disconnect' ? 0 : 5, $mode === 'disconnect' ? 150000 : 0);

            $stallWrites = true;
            $offset = fwrite($channelA, $digestPart1);
            if (!is_int($offset) || $offset >= strlen($digestPart1)) {
                throw new RuntimeException("{$label}: expected partial/stalled write on A");
            }
            $stallWrites = false;
            Co::sleep(0.05);

            fclose($channelB);
            if (!$retryWrite($channelA, $digestPart1, $offset)) {
                throw new RuntimeException("{$label}: failed to finish first part on A");
            }

            $part2Offset = 0;
            $fillSendBuffer($channelA, $digestPart2, $part2Offset, $label);

            if ($mode === 'cancel') {
                $drainDone = new Swoole\Coroutine\Channel(1);
                $drainFinished = false;
                $drainOpen = null;
                $drainCid = go(function () use ($session, &$drainOpen, &$drainFinished, $drainDone): void {
                    $drainOpen = @ssh2_exec($session, 'printf canceled-full-buffer');
                    $drainFinished = true;
                    $drainDone->push(true);
                });
                if ($drainFinished || !Co::cancel($drainCid)) {
                    throw new RuntimeException("{$label}: expected full-buffer drain wait to cancel");
                }
                $drainDone->pop();

                $stallWrites = false;
                $part2Written = $retryWrite($channelA, $digestPart2, $part2Offset);
                $recoveredExec = execOutput($session, 'after-full-buffer-cancel');
                $digest = $readDigest($session, $channelA);
                fclose($channelA);
                ssh2_disconnect($session);
                unset($channelA, $channelB, $session);
                $finish($proxyDone);

                if ($drainOpen !== false || !$part2Written || $recoveredExec !== 'after-full-buffer-cancel' || $digest !== md5($digestBody) . "  -\n") {
                    throw new RuntimeException("{$label} failed: " . json_encode([
                        'drainOpen' => $drainOpen,
                        'part2Written' => $part2Written,
                        'recoveredExec' => $recoveredExec,
                        'digest' => $digest,
                    ]));
                }
            } else {
                $started = microtime(true);
                ssh2_disconnect($session);
                $disconnectElapsed = microtime(true) - $started;
                $stallWrites = false;
                fclose($channelA);
                unset($channelA, $channelB, $session);
                $finish($proxyDone);

                if ($disconnectElapsed >= 0.8) {
                    throw new RuntimeException("{$label} stalled: {$disconnectElapsed}");
                }
            }
            assertNativeBalanced($label, $sessions);
        }

        // 9d. Inbound close timeout during drain keeps the session reusable, including when A starts a partial write during the wait.
        [$session, $proxyDone] = $connect();
        $sessions++;
        $channelA = ssh2_exec($session, 'exec md5sum');
        $channelB = ssh2_exec($session, 'cat >/dev/null');
        stream_set_blocking($channelA, false);
        stream_set_timeout($channelB, 0, 150000);
        ssh2_set_timeout($session, 5);

        $stallWrites = true;
        $offset = fwrite($channelA, $digestPart1);
        if (!is_int($offset) || $offset >= strlen($digestPart1)) {
            throw new RuntimeException('deferred release inbound wait: expected partial/stalled write on A');
        }
        $stallWrites = false;
        Co::sleep(0.05);

        fclose($channelB);
        if (!$retryWrite($channelA, $digestPart1, $offset)) {
            throw new RuntimeException('deferred release inbound wait: failed to recover A');
        }
        // First verify plain inbound close timeout still allows immediate session reuse on the same open.
        $replyDelay = 0.25;
        $reused = execOutput($session, 'after-inbound-drain-wait');
        $replyDelay = 0.0;

        // Next verify a partial nonblocking write on A during C's inbound READ wait is not abandoned on C's timeout.
        $channelC = ssh2_exec($session, 'cat >/dev/null');
        stream_set_timeout($channelC, 0, 150000);
        $stallWrites = true;
        $part2Start = substr($digestPart2, 0, 8192);
        $part2Rest = substr($digestPart2, 8192);
        $offset2 = fwrite($channelA, $part2Start);
        if (!is_int($offset2) || $offset2 >= strlen($part2Start)) {
            throw new RuntimeException('deferred release inbound wait: expected second partial write on A');
        }
        $stallWrites = false;
        Co::sleep(0.05);
        fclose($channelC);
        if (!$retryWrite($channelA, $part2Start, $offset2)) {
            throw new RuntimeException('deferred release inbound wait: failed to finish second part on A');
        }
        Co::sleep(0.05);

        $replyDelay = 0.25;
        $waitDone = new Swoole\Coroutine\Channel(1);
        $waitFinished = false;
        $waitOpen = null;
        go(function () use ($session, &$waitOpen, &$waitFinished, $waitDone): void {
            $waitOpen = @ssh2_exec($session, 'printf blocked-during-inbound-write');
            $waitFinished = true;
            $waitDone->push(true);
        });
        if ($waitFinished) {
            throw new RuntimeException('deferred release inbound wait: expected C drain to suspend on inbound CLOSE reply');
        }
        $stallWrites = true;
        // A small write succeeds here only when C suspended on SW_EVENT_READ rather than ssh2_wait_writable().
        $probeWrite = fwrite($channelA, substr($part2Rest, 0, 256));
        if ($probeWrite !== 256) {
            throw new RuntimeException('deferred release inbound wait: expected C drain to wait on READ, not WRITE');
        }
        $restTail = fwrite($channelA, substr($part2Rest, 256));
        if (!is_int($restTail) || $restTail >= strlen($part2Rest) - 256) {
            throw new RuntimeException('deferred release inbound wait: expected partial write on A during C read wait');
        }
        $restOffset = 256 + $restTail;
        $waitDone->pop();

        $replyDelay = 0.0;
        $stallWrites = false;
        $restWritten = $retryWrite($channelA, $part2Rest, $restOffset);
        $reusedAfterPending = execOutput($session, 'after-inbound-wait-with-pending-a');
        $digest = $readDigest($session, $channelA);
        fclose($channelA);
        ssh2_disconnect($session);
        unset($channelA, $channelB, $channelC, $session);
        $finish($proxyDone);

        if ($reused !== 'after-inbound-drain-wait' || $waitOpen !== false || !$restWritten || $reusedAfterPending !== 'after-inbound-wait-with-pending-a' || $digest !== md5($digestBody) . "  -\n") {
            throw new RuntimeException('deferred release inbound wait failed: ' . json_encode([
                'reused' => $reused,
                'waitOpen' => $waitOpen,
                'restWritten' => $restWritten,
                'reusedAfterPending' => $reusedAfterPending,
                'digest' => $digest,
            ]));
        }
        assertNativeBalanced('deferred release inbound wait', $sessions);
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
cross-channel close recovery: balanced
cross-channel close then abandon: balanced
cross-channel disconnect queued: balanced
cross-channel disconnect during drain: balanced
cross-channel sftp close recovery: balanced
deferred release full buffer recovery: balanced
direct close full buffer recovery: balanced
deferred release full buffer cancel: balanced
deferred release full buffer disconnect: balanced
deferred release inbound wait: balanced
