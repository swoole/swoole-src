--TEST--
SSH2 operations do not use freed session state when disconnected during a wait
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

function runStalledDisconnect(int $passServerReplies, callable $setup, callable $operation): void
{
    $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
    $listener->bind('127.0.0.1', 0);
    $listener->listen();
    $port = $listener->getsockname()['port'];

    $armed = false;
    $remainingReplies = 0;
    $stalled = new Swoole\Coroutine\Channel(1);
    $release = new Swoole\Coroutine\Channel(1);
    $proxyDone = new Swoole\Coroutine\Channel(1);

    go(function () use ($listener, &$armed, &$remainingReplies, $stalled, $release, $proxyDone): void {
        $downstream = $listener->accept();
        $listener->close();
        $upstream = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        if ($downstream === false || !$upstream->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT)) {
            $proxyDone->push(true);
            throw new RuntimeException('Failed to connect the SSH proxy.');
        }

        $relay = static function ($source, $destination, bool $clientToServer) use (
            &$armed,
            &$remainingReplies,
            $stalled,
            $release,
        ): void {
            try {
                while (($data = $source->recv()) !== false && $data !== '') {
                    if ($clientToServer && $armed && $remainingReplies === 0) {
                        $armed = false;
                        $stalled->push(true);
                        $release->pop(5);
                        break;
                    }
                    if ($destination->sendAll($data) !== strlen($data)) {
                        break;
                    }
                    if (!$clientToServer && $armed && $remainingReplies > 0) {
                        $remainingReplies--;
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
        $release->push(true);
        $proxyDone->pop();
        throw new RuntimeException('Failed to authenticate with the SSH fixture.');
    }

    $ctx = $setup($session);

    $remainingReplies = $passServerReplies;
    $armed = true;
    $disconnected = new Swoole\Coroutine\Channel(1);
    go(static function () use ($session, $stalled, $release, $disconnected): void {
        if ($stalled->pop(5) === true) {
            Co::sleep(0.02);
            ssh2_disconnect($session);
        }
        $release->push(true);
        $disconnected->push(true);
    });

    var_dump($operation($session, $ctx));
    $disconnected->pop();
    $proxyDone->pop();
}

Co\run(function (): void {
    // 1. libssh2_session_last_error() after ssh2_sftp() wait is cancelled by disconnect
    runStalledDisconnect(
        0,
        static fn ($session) => null,
        static fn ($session) => ssh2_sftp($session),
    );

    // 2. Recursive ssh2_sftp_mkdir() loop interrupted on an intermediate directory
    runStalledDisconnect(
        0,
        static function ($session) {
            $sftp = ssh2_sftp($session);
            if ($sftp === false) {
                throw new RuntimeException('Failed to initialize SFTP.');
            }
            return $sftp;
        },
        static fn ($session, $sftp) => ssh2_sftp_mkdir($sftp, '/tmp/swoole-disconnect-a/b/c', 0777, true),
    );

    // 3. Post-open channel setup in ssh2_exec() interrupted during libssh2_channel_exec()
    runStalledDisconnect(
        1,
        static fn ($session) => null,
        static fn ($session) => ssh2_exec($session, 'echo hi'),
    );
});
?>
--EXPECTF--
Warning: ssh2_sftp(): Unable to startup SFTP subsystem in %s on line %d
bool(false)
bool(false)

Warning: ssh2_exec(): Unable to request command execution on remote host in %s on line %d
bool(false)
