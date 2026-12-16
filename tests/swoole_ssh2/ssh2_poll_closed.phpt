--TEST--
SSH2 poll reports a stream or session closed while it waits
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

    // The stream is closed by another coroutine
    $channel = ssh2_exec($session, 'sleep 3');
    go(function () use ($channel): void {
        Co::sleep(0.2);
        fclose($channel);
    });
    $desc = [['resource' => $channel, 'events' => SSH2_POLLIN]];
    var_dump(ssh2_poll($desc, 5));
    var_dump($desc[0]['revents'] === SSH2_POLLNVAL);

    // The session is disconnected by another coroutine
    $channel = ssh2_exec($session, 'sleep 3');
    go(function () use ($session): void {
        Co::sleep(0.2);
        ssh2_disconnect($session);
    });
    $desc = [['resource' => $channel, 'events' => SSH2_POLLIN]];
    var_dump(ssh2_poll($desc, 5));
    var_dump($desc[0]['revents'] === (SSH2_POLL_SESSION_CLOSED | SSH2_POLL_CHANNEL_CLOSED));

    // The server's connection drops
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
    $session = $connect('127.0.0.1', $listener->getsockname()['port']);
    $channel = ssh2_exec($session, 'sleep 3');
    go(function () use (&$client): void {
        Co::sleep(0.2);
        $client->shutdown(STREAM_SHUT_RDWR);
    });
    $desc = [['resource' => $channel, 'events' => SSH2_POLLIN]];
    $start = microtime(true);
    var_dump(ssh2_poll($desc, 5));
    var_dump($desc[0]['revents'] === (SSH2_POLL_SESSION_CLOSED | SSH2_POLL_CHANNEL_CLOSED));
    var_dump(microtime(true) - $start < 1);
});
?>
--EXPECT--
int(1)
bool(true)
int(1)
bool(true)
int(1)
bool(true)
bool(true)
