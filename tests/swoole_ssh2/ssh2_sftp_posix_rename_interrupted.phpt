--TEST--
ssh2_sftp_posix_rename: delayed replies succeed and interrupted requests cannot be reused
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_writes_remote();
skip('libssh2 1.11.1 or newer is required', !function_exists('ssh2_sftp_posix_rename'));
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';
require __DIR__ . '/../include/Assert.php';

use SwooleTest\Assert;

Co\run(function (): void {
    $stallReplies = false;
    $replyDelay = 0.0;
    $waiting = new Swoole\Coroutine\Channel(1);
    $connect = static function () use (&$stallReplies, &$replyDelay, $waiting) {
        $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        Assert::true($listener->bind('127.0.0.1', 0));
        Assert::true($listener->listen());
        $port = $listener->getsockname()['port'];
        $proxyDone = new Swoole\Coroutine\Channel(1);
        go(static function () use ($listener, &$stallReplies, &$replyDelay, $waiting, $proxyDone): void {
            $downstream = $listener->accept();
            $listener->close();
            $upstream = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
            if ($downstream === false || !$upstream->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT)) {
                throw new RuntimeException('Failed to connect the SSH proxy.');
            }
            $relay = static function ($source, $destination, bool $serverToClient) use (
                &$stallReplies, &$replyDelay, $waiting
            ): void {
                try {
                    while (($data = $source->recv(4096)) !== false && $data !== '') {
                        if ($serverToClient && $replyDelay > 0) {
                            $delay = $replyDelay;
                            $replyDelay = 0.0;
                            Co::sleep($delay);
                        }
                        if ($serverToClient && $stallReplies) {
                            $waiting->push(true);
                            while ($stallReplies) {
                                Co::sleep(0.01);
                            }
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
            throw new RuntimeException('Failed to authenticate with the SSH fixture.');
        }
        return [$session, $proxyDone];
    };

    $check = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($check === false || !ssh2t_auth($check)) {
        throw new RuntimeException('Failed to connect the verification session.');
    }
    $checkSftp = ssh2_sftp($check);
    $base = ssh2t_tempnam();
    $url = "ssh2.sftp://{$checkSftp}{$base}";
    $names = [];
    try {
        foreach (['delay', 'unlimited', 'timeout', 'cancel'] as $name) {
            foreach (['source', 'dest', 'next', 'next-dest'] as $suffix) {
                $names[] = "{$base}-{$name}-{$suffix}";
                Assert::same(file_put_contents("{$url}-{$name}-{$suffix}", $suffix), strlen($suffix));
            }
        }
        foreach (['delay' => 1, 'unlimited' => 0] as $name => $timeout) {
            [$session, $proxyDone] = $connect();
            $sftp = ssh2_sftp($session);
            ssh2_set_timeout($session, $timeout);
            $replyDelay = 0.05;
            Assert::true(ssh2_sftp_posix_rename($sftp, "{$base}-{$name}-source", "{$base}-{$name}-dest"));
            Assert::same(file_get_contents("{$url}-{$name}-dest"), 'source');
            unset($sftp);
            ssh2_disconnect($session);
            Assert::true($proxyDone->pop(2));
        }

        foreach (['timeout', 'cancel'] as $name) {
            [$session, $proxyDone] = $connect();
            $sftp = ssh2_sftp($session);
            ssh2_set_timeout($session, $name === 'cancel' ? 5 : 0, $name === 'cancel' ? 0 : 200000);
            $done = new Swoole\Coroutine\Channel(1);
            $stallReplies = true;
            $cid = go(static function () use ($sftp, $base, $name, $done): void {
                $result = ssh2_sftp_posix_rename($sftp, "{$base}-{$name}-source", "{$base}-{$name}-dest");
                $error = swoole_last_error();
                $done->push([$result, $error]);
            });
            Assert::true($waiting->pop(2));
            if ($name === 'cancel') {
                Assert::true(Co::cancel($cid));
            }
            $result = $done->pop(2);
            $stallReplies = false;
            Assert::same($result, [false, $name === 'cancel' ? SOCKET_ECANCELED : SOCKET_ETIMEDOUT]);
            Assert::false(ssh2_sftp_posix_rename($sftp, "{$base}-{$name}-next", "{$base}-{$name}-next-dest"));
            Assert::false(@ssh2_sftp_stat($sftp, "{$base}-{$name}-next"));
            // A separate session sees the completed first request and the untouched second pair.
            Assert::same(file_get_contents("{$url}-{$name}-dest"), 'source');
            Assert::same(file_get_contents("{$url}-{$name}-next"), 'next');
            Assert::same(file_get_contents("{$url}-{$name}-next-dest"), 'next-dest');
            unset($sftp);
            ssh2_disconnect($session);
            Assert::true($proxyDone->pop(2));
        }
    } finally {
        $stallReplies = false;
        foreach ($names as $path) {
            @ssh2_sftp_unlink($checkSftp, $path);
        }
        unset($checkSftp);
        ssh2_disconnect($check);
    }
    echo "DONE\n";
});
?>
--EXPECT--
DONE
