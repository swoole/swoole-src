--TEST--
SSH2 sessions honor timeouts, keep channel release local, and refuse reuse after abandonment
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
    $replyDelay = 0.0;

    // Relay the configured SSH fixture through a local TCP proxy that can delay or hold back server replies.
    $connect = static function (bool $authenticate = true) use (&$stallReplies, &$replyDelay) {
        $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        $listener->bind('127.0.0.1', 0);
        $listener->listen();
        $port = $listener->getsockname()['port'];

        go(function () use ($listener, &$stallReplies, &$replyDelay): void {
            $downstream = $listener->accept();
            $listener->close();
            $upstream = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
            if (!$upstream->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT)) {
                throw new RuntimeException('Failed to connect the SSH proxy.');
            }

            $relay = static function ($source, $destination, bool $serverToClient) use (&$stallReplies, &$replyDelay): void {
                try {
                    while (($data = $source->recv()) !== false && $data !== '') {
                        if ($serverToClient && $replyDelay > 0) {
                            $delay = $replyDelay;
                            $replyDelay = 0.0;
                            Co::sleep($delay);
                        }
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
        if ($session === false || ($authenticate && !ssh2t_auth($session))) {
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
    foreach (['a', 'c', 'd1', 'e', 'g'] as $name) {
        file_put_contents("ssh2.sftp://{$checkId}{$base}-{$name}", $name);
    }

    // Delayed replies within the configured timeout (and with timeout disabled) must succeed on both helpers.
    $session = $connect();
    $sftp = ssh2_sftp($session);
    $id = (int) $sftp;
    ssh2_set_timeout($session, 1);
    $replyDelay = 0.15;
    var_dump(ssh2_sftp_rename($sftp, "{$base}-d1", "{$base}-d2"));
    $replyDelay = 0.15;
    $delayedOpen = fopen("ssh2.sftp://{$id}{$base}-d2", 'rb');
    var_dump(is_resource($delayedOpen));
    if (is_resource($delayedOpen)) {
        fclose($delayedOpen);
    }
    ssh2_set_timeout($session, 0);
    $replyDelay = 0.15;
    var_dump(ssh2_sftp_rename($sftp, "{$base}-d2", "{$base}-d3"));
    unset($sftp);
    ssh2_disconnect($session);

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
    var_dump(feof($channel), fread($channel, 1), fwrite($channel, 'x'), ssh2_shell_resize($channel, 80, 24));
    var_dump(ssh2_auth_none($session, TEST_SSH2_USER));
    fclose($channel);
    unset($sftp);
    ssh2_disconnect($session);

    // A timed-out auth-methods query must fail, abandon the session, and refuse retries.
    $session = $connect(false);
    $password = is_string(TEST_SSH2_PASS) ? TEST_SSH2_PASS : 'invalid';
    ssh2_set_timeout($session, 0, 200000);
    $stallReplies = true;
    var_dump(@ssh2_auth_password($session, TEST_SSH2_USER, $password));
    $stallReplies = false;
    var_dump(@ssh2_auth_password($session, TEST_SSH2_USER, $password));
    var_dump(ssh2_auth_none($session, TEST_SSH2_USER));
    ssh2_disconnect($session);

    // Likewise, the second open must not return the handle the server opened for the first.
    $session = $connect();
    $sftp = ssh2_sftp($session);
    $id = (int) $sftp;
    ssh2_set_timeout($session, 0, 500000);
    $stallReplies = true;
    var_dump(@fopen("ssh2.sftp://{$id}{$base}-x", 'w'));
    $stallReplies = false;
    var_dump(@fopen("ssh2.sftp://{$id}{$base}-y", 'w'));
    unset($sftp);
    ssh2_disconnect($session);

    // Cancelling a coroutine waiting for an SFTP reply must preserve ECANCELED and abandon the session.
    $session = $connect();
    $sftp = ssh2_sftp($session);
    ssh2_set_timeout($session, 5);
    $stallReplies = true;
    $cancelResult = null;
    $cancelErr = null;
    $done = new Swoole\Coroutine\Channel(1);
    $cid = go(static function () use ($sftp, $base, &$cancelResult, &$cancelErr, $done): void {
        $cancelResult = ssh2_sftp_rename($sftp, "{$base}-e", "{$base}-f");
        $cancelErr = swoole_last_error();
        $done->push(true);
    });
    Co::sleep(0.15);
    var_dump(Co::cancel($cid));
    $done->pop();
    $stallReplies = false;
    var_dump($cancelResult);
    var_dump($cancelErr === SOCKET_ECANCELED);
    var_dump(ssh2_sftp_rename($sftp, "{$base}-g", "{$base}-h"));
    unset($sftp);
    ssh2_disconnect($session);

    // A timeout while closing one channel must not disconnect another channel on the same session.
    $channelA = ssh2_exec($check, 'sleep 2');
    $channelB = ssh2_exec($check, 'cat');
    if ($channelA === false || $channelB === false) {
        throw new RuntimeException('Failed to open the SSH channels.');
    }
    stream_set_timeout($channelA, 0, 100000);
    $startedAt = microtime(true);
    fclose($channelA);
    var_dump(microtime(true) - $startedAt < 1.0);
    var_dump(fwrite($channelB, 'ok') === 2);
    var_dump(ssh2_send_eof($channelB));
    var_dump(stream_get_contents($channelB));
    fclose($channelB);

    // Waiting for a forwarded connection leaves nothing outstanding, so the checks below can reuse
    // the session after the wait times out.
    $listener = ssh2_forward_listen($check, 0);
    ssh2_set_timeout($check, 0, 200000);
    var_dump(ssh2_forward_accept($listener));
    ssh2_set_timeout($check, 0);

    foreach (['c', 'd', 'y', 'g', 'h', 'd3'] as $name) {
        var_dump(@ssh2_sftp_stat($checkSftp, "{$base}-{$name}") !== false);
    }
    foreach (['a', 'b', 'c', 'd', 'd1', 'd2', 'd3', 'e', 'f', 'g', 'h', 'x', 'y'] as $name) {
        @ssh2_sftp_unlink($checkSftp, "{$base}-{$name}");
    }
    unset($listener, $checkSftp);
    ssh2_disconnect($check);
});
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(false)
bool(false)
bool(true)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(true)
bool(false)
bool(true)
bool(false)
bool(true)
bool(true)
bool(true)
string(2) "ok"
bool(false)
bool(true)
bool(false)
bool(false)
bool(true)
bool(false)
bool(true)
