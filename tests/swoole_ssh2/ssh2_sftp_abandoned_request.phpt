--TEST--
SSH2 sessions refuse further requests after a timed-out SFTP request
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
    $stallReplies = false;

    // Relay the configured SSH fixture through a local TCP proxy that can hold back the server's replies.
    $connect = static function () use (&$stallReplies) {
        $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        $listener->bind('127.0.0.1', 0);
        $listener->listen();
        $port = $listener->getsockname()['port'];

        go(function () use ($listener, &$stallReplies): void {
            $downstream = $listener->accept();
            $listener->close();
            $upstream = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
            if (!$upstream->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT)) {
                throw new RuntimeException('Failed to connect the SSH proxy.');
            }

            $relay = static function ($source, $destination, bool $serverToClient) use (&$stallReplies): void {
                try {
                    while (($data = $source->recv()) !== false && $data !== '') {
                        while ($serverToClient && $stallReplies) {
                            Co::sleep(0.05);
                        }
                        if ($destination->sendAll($data) !== strlen($data)) {
                            break;
                        }
                    }
                } finally {
                    // Either EOF closes both sides and wakes the other relay coroutine.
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

    $check = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($check === false || !ssh2t_auth($check)) {
        throw new RuntimeException('Failed to authenticate with the SSH fixture.');
    }
    $checkSftp = ssh2_sftp($check);
    $checkId = (int) $checkSftp;
    $base = ssh2t_tempnam();
    foreach (['a', 'c'] as $name) {
        file_put_contents("ssh2.sftp://{$checkId}{$base}-{$name}", $name);
    }

    // The server completes the first rename while the relay holds back its reply, so the second rename
    // must not report that reply as its own.
    $session = $connect();
    $sftp = ssh2_sftp($session);
    $channel = ssh2_exec($session, 'cat');
    ssh2_set_timeout($session, 0, 500000);
    $stallReplies = true;
    var_dump(ssh2_sftp_rename($sftp, "{$base}-a", "{$base}-b"));
    $stallReplies = false;
    var_dump(ssh2_sftp_rename($sftp, "{$base}-c", "{$base}-d"));
    var_dump(feof($channel), fread($channel, 1), fwrite($channel, 'x'));
    var_dump(ssh2_auth_none($session, TEST_SSH2_USER));

    // Likewise, the second open must not return the handle the server opened for the first.
    $session = $connect();
    $sftp = ssh2_sftp($session);
    $id = (int) $sftp;
    ssh2_set_timeout($session, 0, 500000);
    $stallReplies = true;
    var_dump(@fopen("ssh2.sftp://{$id}{$base}-x", 'w'));
    $stallReplies = false;
    var_dump(@fopen("ssh2.sftp://{$id}{$base}-y", 'w'));

    // Waiting for a forwarded connection leaves nothing outstanding, so the checks below can reuse
    // the session after the wait times out.
    $listener = ssh2_forward_listen($check, 0);
    ssh2_set_timeout($check, 0, 200000);
    var_dump(ssh2_forward_accept($listener));
    ssh2_set_timeout($check, 0);

    foreach (['c', 'd', 'y'] as $name) {
        var_dump(@ssh2_sftp_stat($checkSftp, "{$base}-{$name}") !== false);
    }
    foreach (['a', 'b', 'c', 'd', 'x', 'y'] as $name) {
        @ssh2_sftp_unlink($checkSftp, "{$base}-{$name}");
    }
});
?>
--EXPECT--
bool(false)
bool(false)
bool(true)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(true)
bool(false)
bool(false)
