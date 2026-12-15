--TEST--
SSH2 abandoned SFTP handle closes release native allocations after delayed replies and interrupted sends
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

Co\run(function (): void {
    $stallReplies = false;
    $stallWrites = false;
    $writesStalled = false;

    $connect = static function (bool $smallRecvBuf = false) use (&$stallReplies, &$stallWrites, &$writesStalled) {
        $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        if ($smallRecvBuf) {
            $listener->setOption(SOL_SOCKET, SO_RCVBUF, 4096);
        }
        $listener->bind('127.0.0.1', 0);
        $listener->listen();
        $port = $listener->getsockname()['port'];

        go(function () use ($listener, &$stallReplies, &$stallWrites, &$writesStalled): void {
            $downstream = $listener->accept();
            $listener->close();
            $upstream = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
            if (!$upstream->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT)) {
                throw new RuntimeException('Failed to connect the SSH proxy.');
            }

            $relay = static function ($source, $destination, bool $serverToClient) use (&$stallReplies, &$stallWrites, &$writesStalled): void {
                try {
                    while (true) {
                        while (!$serverToClient && $stallWrites) {
                            $writesStalled = true;
                            Co::sleep(0.05);
                        }
                        $data = $source->recv(4096);
                        if ($data === false || $data === '') {
                            break;
                        }
                        while ($serverToClient && $stallReplies) {
                            Co::sleep(0.05);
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
    $filePath = "{$base}-file";
    $writePath = "{$base}-write";
    $sessions = 0;

    // 1. Delayed FXP_CLOSE reply on a file handle.
    $session = $connect();
    $sessions++;
    $sftp = ssh2_sftp($session);
    $id = (int) $sftp;
    if (!ssh2_sftp_mkdir($sftp, $dirPath, 0700)) {
        throw new RuntimeException('Failed to create test directory.');
    }
    $stream = fopen("ssh2.sftp://{$id}{$filePath}", 'wb');
    if ($stream === false || fwrite($stream, 'abc') !== 3) {
        throw new RuntimeException('Failed to open or write SFTP file.');
    }
    $warnings = [];
    set_error_handler(static function (int $level, string $message) use (&$warnings): bool {
        $warnings[] = $message;
        return true;
    });
    ssh2_set_timeout($session, 0, 200000);
    $stallReplies = true;
    fclose($stream);
    $stallReplies = false;
    restore_error_handler();
    var_dump(count($warnings) === 1 && str_contains($warnings[0], 'SFTP CLOSE not confirmed'));
    unset($stream, $sftp);
    ssh2_disconnect($session);
    unset($session);
    assertNativeBalanced('delayed file close', $sessions);

    // 2. Delayed FXP_CLOSE reply on a directory handle.
    $session = $connect();
    $sessions++;
    $sftp = ssh2_sftp($session);
    $id = (int) $sftp;
    $dir = opendir("ssh2.sftp://{$id}{$dirPath}");
    if ($dir === false || readdir($dir) === false) {
        throw new RuntimeException('Failed to open or read SFTP directory.');
    }
    ssh2_set_timeout($session, 0, 200000);
    $stallReplies = true;
    closedir($dir);
    $stallReplies = false;
    unset($dir, $sftp);
    ssh2_disconnect($session);
    unset($session);
    assertNativeBalanced('delayed dir close', $sessions);

    // 3. Interrupted SFTP send under TCP backpressure (client-to-server stalled only), followed by close.
    $session = $connect(true);
    $sessions++;
    $probe = ssh2_exec($session, 'cat');
    if ($probe === false) {
        throw new RuntimeException('Failed to open probe channel.');
    }
    $socket = socket_import_stream($probe);
    if ($socket === false || !socket_set_option($socket, SOL_SOCKET, SO_SNDBUF, 4096)) {
        throw new RuntimeException('Failed to limit the SSH send buffer.');
    }
    unset($socket);
    fclose($probe);

    $sftp = ssh2_sftp($session);
    $id = (int) $sftp;
    $stream = fopen("ssh2.sftp://{$id}{$writePath}", 'wb');
    if ($stream === false) {
        throw new RuntimeException('Failed to open SFTP write stream.');
    }
    $payload = str_repeat('x', 262144);
    ssh2_set_timeout($session, 0, 300000);
    $writesStalled = false;
    $stallWrites = true;
    $written = @fwrite($stream, $payload);
    $warnings = [];
    set_error_handler(static function (int $level, string $message) use (&$warnings): bool {
        $warnings[] = $message;
        return true;
    });
    fclose($stream);
    $stallWrites = false;
    restore_error_handler();
    var_dump($writesStalled);
    var_dump($written === false || $written < strlen($payload));
    var_dump(count($warnings) === 1 && str_contains($warnings[0], 'SFTP CLOSE not confirmed'));
    unset($stream, $sftp);
    ssh2_disconnect($session);
    unset($session);
    assertNativeBalanced('interrupted send close', $sessions);

    // Clean up remote fixture files and verify the interrupted send did not deliver the whole payload.
    $cleanup = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($cleanup === false || !ssh2t_auth($cleanup)) {
        throw new RuntimeException('Failed to connect cleanup session.');
    }
    $sessions++;
    $cleanupSftp = ssh2_sftp($cleanup);
    $stat = @ssh2_sftp_stat($cleanupSftp, $writePath);
    var_dump($stat === false || $stat['size'] < strlen($payload));
    @ssh2_sftp_unlink($cleanupSftp, $filePath);
    @ssh2_sftp_unlink($cleanupSftp, $writePath);
    @ssh2_sftp_rmdir($cleanupSftp, $dirPath);
    unset($cleanupSftp);
    ssh2_disconnect($cleanup);
    unset($cleanup);
    assertNativeBalanced('cleanup', $sessions);
});
?>
--EXPECT--
bool(true)
delayed file close: balanced
delayed dir close: balanced
bool(true)
bool(true)
bool(true)
interrupted send close: balanced
bool(true)
cleanup: balanced
