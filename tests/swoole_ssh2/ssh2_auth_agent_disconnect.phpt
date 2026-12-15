--TEST--
ssh2_auth_agent() handles concurrent ssh2_disconnect() during method lookup and agent auth
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_pubkey();
skip('ssh2_auth_agent() is not available', !function_exists('ssh2_auth_agent'));
skip('proc_open() is required', !function_exists('proc_open'));
skip('UNIX domain sockets are required', DIRECTORY_SEPARATOR !== '/');
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

$pubParts = preg_split('/\s+/', trim((string) file_get_contents(TEST_SSH2_PUB_KEY)));
if (!isset($pubParts[1])) {
    throw new RuntimeException('Failed to parse test public key.');
}
$keyBlobB64 = $pubParts[1];

$dir = sys_get_temp_dir() . '/swoole_ssh2_agent_' . uniqid('', true);
if (!mkdir($dir, 0700)) {
    throw new RuntimeException('Failed to create temporary directory.');
}
$sock = "{$dir}/agent.sock";
$listedFlag = "{$dir}/listed";

// Minimal single-request ssh-agent responder: writes the marker before replying with one
// key blob, then exits. Because libssh2_agent_list_identities() blocks synchronously on the
// UNIX socket, the next client->server SSH packet can only come from libssh2_agent_userauth().
$agentCode = <<<'PHP'
$sock = $argv[1];
$blob = base64_decode($argv[2], true);
$listedFlag = $argv[3];
$server = stream_socket_server("unix://{$sock}", $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, "listen failed: {$errstr}\n");
    exit(1);
}
fwrite(STDOUT, "ready\n");
fflush(STDOUT);
if (($conn = @stream_socket_accept($server, 30)) !== false) {
    $hdr = fread($conn, 4);
    if (strlen($hdr) === 4) {
        $len = unpack('N', $hdr)[1];
        $req = $len > 0 ? fread($conn, $len) : '';
        if ($req !== '' && ord($req[0]) === 11) {
            file_put_contents($listedFlag, '1');
            $comment = 'test';
            $payload = chr(12)
                . pack('N', 1)
                . pack('N', strlen($blob)) . $blob
                . pack('N', strlen($comment)) . $comment;
            fwrite($conn, pack('N', strlen($payload)) . $payload);
            fflush($conn);
        }
    }
    fclose($conn);
}
fclose($server);
PHP;

$pipes = [];
$agentProc = proc_open(
    [PHP_BINARY, '-n', '-r', $agentCode, '--', $sock, $keyBlobB64, $listedFlag],
    [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
    $pipes,
);
if (!is_resource($agentProc)) {
    @rmdir($dir);
    throw new RuntimeException('Failed to start temporary agent responder.');
}

try {
    if (trim((string) fgets($pipes[1])) !== 'ready') {
        throw new RuntimeException('Temporary agent responder did not start.');
    }
    fclose($pipes[1]);
    $pipes[1] = null;
    putenv("SSH_AUTH_SOCK={$sock}");

    Co\run(function () use ($listedFlag): void {
        $runCase = static function (bool $waitForAgentList) use ($listedFlag): void {
            @unlink($listedFlag);

            $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
            $listener->bind('127.0.0.1', 0);
            $listener->listen();
            $port = $listener->getsockname()['port'];

            $armed = false;
            $stalledHit = false;
            $stalled = new Swoole\Coroutine\Channel(1);
            $release = new Swoole\Coroutine\Channel(1);
            $proxyDone = new Swoole\Coroutine\Channel(1);

            go(function () use (
                $listener,
                $listedFlag,
                $waitForAgentList,
                &$armed,
                &$stalledHit,
                $stalled,
                $release,
                $proxyDone,
            ): void {
                $downstream = $listener->accept();
                $listener->close();
                $upstream = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
                if ($downstream === false || !$upstream->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT)) {
                    $proxyDone->push(true);
                    throw new RuntimeException('Failed to connect the SSH proxy.');
                }

                $relay = static function ($source, $destination, bool $clientToServer) use (
                    $listedFlag,
                    $waitForAgentList,
                    &$armed,
                    &$stalledHit,
                    $stalled,
                    $release,
                ): void {
                    try {
                        while (($data = $source->recv()) !== false && $data !== '') {
                            if ($clientToServer && $waitForAgentList && !$armed && is_file($listedFlag)) {
                                $armed = true;
                            }
                            if ($clientToServer && $armed) {
                                $armed = false;
                                $stalledHit = true;
                                $stalled->push(true);
                                $release->pop(5);
                                break;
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
                    $relay($upstream, $downstream, false);
                    $peerDone->push(true);
                });
                $relay($downstream, $upstream, true);
                $peerDone->pop();
                $proxyDone->push(true);
            });

            $session = ssh2_connect('127.0.0.1', $port);
            if ($session === false) {
                $release->push(true);
                $proxyDone->pop();
                throw new RuntimeException('Failed to connect to the SSH fixture.');
            }

            if (!$waitForAgentList) {
                $armed = true;
            }

            $disconnected = new Swoole\Coroutine\Channel(1);
            go(static function () use ($session, $stalled, $release, $disconnected): void {
                if ($stalled->pop(5) === true) {
                    Co::sleep(0.02);
                    ssh2_disconnect($session);
                }
                $release->push(true);
                $disconnected->push(true);
            });

            var_dump(ssh2_auth_agent($session, TEST_SSH2_USER));
            $disconnected->pop();
            $proxyDone->pop();
            var_dump($stalledHit, is_file($listedFlag));
        };

        // 1. Disconnect during initial libssh2_userauth_list()
        $runCase(false);

        // 2. Disconnect during libssh2_agent_userauth() after identities are fetched from the agent
        $runCase(true);
    });
} finally {
    if (isset($pipes[1]) && is_resource($pipes[1])) {
        fclose($pipes[1]);
    }
    proc_terminate($agentProc);
    proc_close($agentProc);
    @unlink($listedFlag);
    @unlink($sock);
    @rmdir($dir);
}
?>
--EXPECT--
bool(false)
bool(true)
bool(false)
bool(false)
bool(true)
bool(true)
