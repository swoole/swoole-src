--TEST--
ssh2_sftp: fsync() and fdatasync() ask the server to flush an SFTP file stream
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_writes_remote();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

function ssh2t_session()
{
    $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($session === false || !ssh2t_auth($session)) {
        throw new RuntimeException('Failed to connect to the SSH fixture.');
    }
    return $session;
}

Co\run(function (): void {
    $sftp = ssh2_sftp(ssh2t_session());

    $path   = ssh2t_tempnam();
    $stream = fopen("ssh2.sftp://{$sftp}{$path}", 'w');
    fwrite($stream, 'payload');
    var_dump(fsync($stream));
    var_dump(fdatasync($stream));
    fclose($stream);
    var_dump(file_get_contents("ssh2.sftp://{$sftp}{$path}"));

    $session = ssh2t_session();
    $other   = ssh2_sftp($session);
    $stream  = fopen("ssh2.sftp://{$other}{$path}", 'r+');
    ssh2_disconnect($session);
    var_dump(fsync($stream));
    fclose($stream);

    // A timed-out fsync() or fdatasync() abandons the session so a later call on another file cannot consume its stale reply.
    $pathB = ssh2t_tempnam();
    file_put_contents("ssh2.sftp://{$sftp}{$pathB}", 'payload-b');

    foreach (['fsync', 'fdatasync'] as $syncFn) {
        $holdReply = false;
        $stalled = new Swoole\Coroutine\Channel(1);
        $release = new Swoole\Coroutine\Channel(1);
        $proxyDone = new Swoole\Coroutine\Channel(1);
        $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        $listener->bind('127.0.0.1', 0);
        $listener->listen();
        $port = $listener->getsockname()['port'];
        go(function () use ($listener, &$holdReply, $stalled, $release, $proxyDone): void {
            $downstream = $listener->accept();
            $listener->close();
            $upstream = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
            if ($downstream === false || !$upstream->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT)) {
                $proxyDone->push(true);
                throw new RuntimeException('Failed to connect the SSH proxy.');
            }
            $relay = static function ($source, $destination, bool $serverToClient) use (&$holdReply, $stalled, $release): void {
                try {
                    while (($data = $source->recv(4096)) !== false && $data !== '') {
                        if ($serverToClient && $holdReply) {
                            $holdReply = false;
                            $stalled->push(true);
                            $release->pop(5);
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

        $stalledSession = ssh2_connect('127.0.0.1', $port);
        if ($stalledSession === false || !ssh2t_auth($stalledSession)) {
            $release->push(true);
            $proxyDone->pop(5);
            throw new RuntimeException('Failed to connect through the SSH proxy.');
        }
        $stalledSftp = ssh2_sftp($stalledSession);
        $streamA = fopen("ssh2.sftp://{$stalledSftp}{$path}", 'r+');
        $streamB = fopen("ssh2.sftp://{$stalledSftp}{$pathB}", 'r+');
        ssh2_set_timeout($stalledSession, 0, 200000);
        $holdReply = true;
        var_dump($syncFn($streamA));
        $reached = $stalled->pop(0.01) === true;
        $release->push(true);
        ssh2_set_timeout($stalledSession, 5);
        var_dump($syncFn($streamB));
        @fclose($streamA);
        @fclose($streamB);
        unset($streamA, $streamB, $stalledSftp);
        ssh2_disconnect($stalledSession);
        unset($stalledSession);
        if (!$reached || $proxyDone->pop(5) !== true) {
            throw new RuntimeException("Expected {$syncFn}() reply to stall and proxy to exit.");
        }
    }

    ssh2_sftp_unlink($sftp, $pathB);
    ssh2_sftp_unlink($sftp, $path);
});
?>
--EXPECT--
bool(true)
bool(true)
string(7) "payload"
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
