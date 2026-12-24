--TEST--
SSH2 read_output stops cleanly when a stream closes or the session drops during a wait
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

Co\run(function (): void {
    $connect = function (string $host, int $port) {
        $session = ssh2_connect($host, $port);
        if ($session === false || !ssh2t_auth($session)) {
            throw new RuntimeException('Failed to connect to the SSH fixture.');
        }
        return $session;
    };
    $session = $connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);

    // Closing stdout from another coroutine during a wait
    $stdout = ssh2_exec($session, 'sleep 3');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    $closed = new Swoole\Coroutine\Channel(1);
    go(function () use ($stdout, $closed): void {
        Co::sleep(0.15);
        $closed->push(fclose($stdout));
    });
    $started = microtime(true);
    var_dump(ssh2_read_output($stdout, $stderr, 8192, 5.0));
    var_dump(microtime(true) - $started < 1.0);
    var_dump($closed->pop(5));
    fclose($stderr);

    // Closing stderr from another coroutine during a wait
    $stdout = ssh2_exec($session, 'sleep 3');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    $closed = new Swoole\Coroutine\Channel(1);
    go(function () use ($stderr, $closed): void {
        Co::sleep(0.15);
        $closed->push(fclose($stderr));
    });
    $started = microtime(true);
    var_dump(ssh2_read_output($stdout, $stderr, 8192, 5.0));
    var_dump(microtime(true) - $started < 1.0);
    var_dump($closed->pop(5));
    fclose($stdout);

    // Session stays usable after closing a waited stream
    $stdout = ssh2_exec($session, 'printf still-usable');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    $usable = '';
    while (($chunks = ssh2_read_output($stdout, $stderr, 8192, 5.0)) !== null) {
        if ($chunks === false || $chunks === []) {
            throw new RuntimeException('Unexpected failure reading after stream close.');
        }
        $usable .= $chunks[SSH2_STREAM_STDIO] ?? '';
    }
    var_dump($usable);
    var_dump(ssh2_read_output($stdout, $stderr, 8192, 5.0));
    fclose($stderr);
    fclose($stdout);

    // Disconnecting the session from another coroutine during a wait
    $stdout = ssh2_exec($session, 'sleep 3');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    go(function () use ($session): void {
        Co::sleep(0.15);
        ssh2_disconnect($session);
    });
    $started = microtime(true);
    var_dump(ssh2_read_output($stdout, $stderr, 8192, 5.0));
    var_dump(microtime(true) - $started < 1.0);
    fclose($stderr);
    fclose($stdout);

    // Abrupt TCP connection drop via relay
    $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
    $listener->bind('127.0.0.1', 0);
    $listener->listen();
    $client = null;
    go(function () use ($listener, &$client): void {
        $client = $listener->accept();
        $server = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        $server->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
        go(function () use ($client, $server): void {
            while (($data = $server->recv()) !== false && $data !== '' && $client->sendAll($data) === strlen($data));
        });
        while (($data = $client->recv()) !== false && $data !== '' && $server->sendAll($data) === strlen($data));
        $server->close();
    });
    $relaySession = $connect('127.0.0.1', $listener->getsockname()['port']);
    $stdout = ssh2_exec($relaySession, 'sleep 3');
    $stderr = ssh2_fetch_stream($stdout, SSH2_STREAM_STDERR);
    go(function () use (&$client): void {
        Co::sleep(0.15);
        $client->shutdown(STREAM_SHUT_RDWR);
    });
    $started = microtime(true);
    var_dump(ssh2_read_output($stdout, $stderr, 8192, 5.0));
    var_dump(microtime(true) - $started < 1.0);
    fclose($stderr);
    fclose($stdout);
    ssh2_disconnect($relaySession);
    $listener->close();
});
?>
--EXPECT--
bool(false)
bool(true)
bool(true)
bool(false)
bool(true)
bool(true)
string(12) "still-usable"
NULL
bool(false)
bool(true)
bool(false)
bool(true)
