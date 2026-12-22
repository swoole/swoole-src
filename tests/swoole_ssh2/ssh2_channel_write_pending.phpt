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
        $channel = ssh2_exec($session, "IFS= read -r _; printf '>ready\\n'; exec md5sum");
        if ($channel === false) {
            throw new RuntimeException('Failed to open the SSH channel.');
        }

        // Import the socket before triggering the banner, since socket_import_stream() flushes the stream.
        $socket = socket_import_stream($channel);
        if ($socket === false || !socket_set_option($socket, SOL_SOCKET, SO_SNDBUF, 4096)) {
            throw new RuntimeException('Failed to limit the SSH send buffer.');
        }

        // Read one unbuffered byte so the remainder of the banner packet stays queued in libssh2.
        if (fwrite($channel, "\n") !== 1 || stream_set_read_buffer($channel, 0) !== 0 || fread($channel, 1) !== '>') {
            throw new RuntimeException('Failed to synchronize the channel banner.');
        }

        ssh2_set_timeout($session, 0, 500000);
        stream_set_blocking($channel, $blocking);
        return [$channel, $socket];
    };

    $fetch = static function ($channel, int $streamid) {
        $sub = ssh2_fetch_stream($channel, $streamid);
        if ($sub === false) {
            throw new RuntimeException("Failed to fetch stream {$streamid}.");
        }
        return $sub;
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

    // Checks that the banner was preserved and the remote received the body exactly once
    $digest = static function ($session, $channel) use ($body): bool {
        stream_set_blocking($channel, true);
        ssh2_set_timeout($session, 5);
        ssh2_send_eof($channel);
        return stream_get_contents($channel) === "ready\n" . md5($body) . "  -\n";
    };

    foreach ([true, false] as $blocking) {
        foreach ([true, false] as $fetchBefore) {
            $session = $connect();
            [$channel, $socket] = $open($session, $blocking);

            if ($fetchBefore) {
                $stdio = $fetch($channel, SSH2_STREAM_STDIO);
                $stderr = $fetch($channel, SSH2_STREAM_STDERR);
            }

            $stallWrites = true;
            $offset = (int) fwrite($channel, $body);
            $stallWrites = false;

            if (!$fetchBefore) {
                $stdio = $fetch($channel, SSH2_STREAM_STDIO);
                $stderr = $fetch($channel, SSH2_STREAM_STDERR);
            }

            $wrong = str_repeat('#', strlen($body) - $offset);
            $matching = substr($body, $offset);

            // libssh2 still holds part of the body on the channel, so mismatched writes on either STDIO handle
            // and even matching bytes on a different stream ID must fail without completing it.
            var_dump(
                fwrite($channel, 'XYZ'),
                fwrite($channel, $wrong),
                fwrite($stdio, 'XYZ'),
                fwrite($stdio, $wrong),
                fwrite($stderr, $matching)
            );

            // Closing one handle while another stays open must preserve both the pending write and queued output.
            if ($fetchBefore) {
                fclose($stdio);
                $survivor = $channel;
            } else {
                fclose($channel);
                $survivor = $stdio;
            }

            var_dump(
                fwrite($survivor, 'XYZ'),
                fwrite($survivor, $wrong),
                fwrite($stderr, $matching)
            );

            fclose($stderr);

            // An explicit flush on the last handle must preserve the pending write and the queued banner.
            if (fflush($survivor) !== false) {
                throw new RuntimeException('Expected fflush() to fail while a channel write is pending.');
            }
            if (fwrite($survivor, 'XYZ') !== false) {
                throw new RuntimeException('fflush() lost the pending channel write.');
            }

            var_dump($retry($survivor, $offset), $digest($session, $survivor));
            unset($socket);
            fclose($survivor);
            ssh2_disconnect($session);
        }
    }
});
?>
--EXPECT--
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(true)
bool(true)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(true)
bool(true)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(true)
bool(true)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(true)
bool(true)
