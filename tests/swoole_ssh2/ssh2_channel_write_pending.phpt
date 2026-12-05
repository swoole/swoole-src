--TEST--
SSH2 channel writes after a timed-out or would-block write must resend its bytes
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
skip('socket_import_stream() is required', !function_exists('socket_import_stream'));
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

Co\run(function (): void {
    $stallWrites = false;

    // Relay the configured SSH fixture through a local TCP proxy. Pausing the proxy's reads leaves a
    // channel write partly sent.
    $connect = static function () use (&$stallWrites) {
        $listener = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        $listener->setOption(SOL_SOCKET, SO_RCVBUF, 4096);
        $listener->bind('127.0.0.1', 0);
        $listener->listen();
        $port = $listener->getsockname()['port'];

        go(function () use ($listener, &$stallWrites): void {
            $downstream = $listener->accept();
            $listener->close();
            $upstream = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
            if (!$upstream->connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT)) {
                throw new RuntimeException('Failed to connect the SSH proxy.');
            }

            $relay = static function ($source, $destination, bool $clientToServer) use (&$stallWrites): void {
                try {
                    while (true) {
                        while ($clientToServer && $stallWrites) {
                            Co::sleep(0.05);
                        }
                        $data = $source->recv(4096);
                        if ($data === false || $data === '' || $destination->sendAll($data) !== strlen($data)) {
                            break;
                        }
                    }
                } finally {
                    // Either EOF closes both sides and wakes the other relay coroutine.
                    $source->close();
                    $destination->close();
                }
            };
            go(static fn () => $relay($upstream, $downstream, false));
            $relay($downstream, $upstream, true);
        });

        $session = ssh2_connect('127.0.0.1', $port);
        if ($session === false || !ssh2t_auth($session)) {
            throw new RuntimeException('Failed to authenticate with the SSH fixture.');
        }
        return $session;
    };

    $body = substr(str_repeat(implode('', range('a', 'z')), 2600), 0, 65536);

    $open = static function ($session, bool $blocking): array {
        $channel = ssh2_exec($session, 'md5sum');
        if ($channel === false) {
            throw new RuntimeException('Failed to open the SSH channel.');
        }
        $socket = socket_import_stream($channel);
        if ($socket === false || !socket_set_option($socket, SOL_SOCKET, SO_SNDBUF, 4096)) {
            throw new RuntimeException('Failed to limit the SSH send buffer.');
        }
        ssh2_set_timeout($session, 0, 500000);
        stream_set_blocking($channel, $blocking);
        return [$channel, $socket];
    };

    // Retries the body from the reported offset until all of it is written
    $retry = static function ($channel, int $offset) use ($body): bool {
        for ($attempts = 0; $offset < strlen($body) && $attempts < 500; $attempts++) {
            $written = fwrite($channel, substr($body, $offset));
            if ($written === false) {
                break;
            }
            if ($written === 0) {
                Co::sleep(0.01);
            }
            $offset += $written;
        }
        return $offset === strlen($body);
    };

    // Checks that the remote received the body exactly once
    $digest = static function ($session, $channel) use ($body): bool {
        stream_set_blocking($channel, true);
        ssh2_set_timeout($session, 5);
        ssh2_send_eof($channel);
        return trim(stream_get_contents($channel)) === md5($body) . '  -';
    };

    foreach ([true, false] as $blocking) {
        $session = $connect();
        [$channel, $socket] = $open($session, $blocking);
        $stallWrites = true;
        $offset = (int) fwrite($channel, $body);
        $stallWrites = false;

        // libssh2 still holds part of the body, so a shorter or different write must fail instead of completing it.
        var_dump(fwrite($channel, 'XYZ'), fwrite($channel, str_repeat('#', strlen($body) - $offset)));
        var_dump($retry($channel, $offset), $digest($session, $channel));
        unset($socket);
        fclose($channel);
        ssh2_disconnect($session);
    }
});
?>
--EXPECT--
bool(false)
bool(false)
bool(true)
bool(true)
bool(false)
bool(false)
bool(true)
bool(true)
