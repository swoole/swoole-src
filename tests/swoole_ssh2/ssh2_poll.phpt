--TEST--
SSH2 poll waits for channel events without blocking other coroutines
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

Co\run(function (): void {
    $connect = function () {
        $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
        if ($session === false || !ssh2t_auth($session)) {
            throw new RuntimeException('Failed to connect to the SSH fixture.');
        }
        return $session;
    };
    $session = $connect();

    // Output that reached the socket before the call
    $quiet = ssh2_exec($session, 'sleep 1');
    $channel = ssh2_exec($session, 'printf out; sleep 1');
    Co::sleep(0.5);
    $desc = [
        ['resource' => $quiet, 'events' => SSH2_POLLIN],
        ['resource' => $channel, 'events' => SSH2_POLLIN],
    ];
    var_dump(ssh2_poll($desc, 0));
    var_dump($desc[0]['revents']);
    var_dump(($desc[1]['revents'] & SSH2_POLLIN) !== 0);
    fclose($quiet);
    fclose($channel);

    // stderr output while another coroutine keeps running
    $ticks = 0;
    $done = false;
    go(function () use (&$ticks, &$done): void {
        while (!$done) {
            $ticks++;
            Co::sleep(0.05);
        }
    });
    $channel = ssh2_exec($session, 'sleep 0.5; printf err >&2; sleep 1');
    $desc = ['cmd' => ['resource' => $channel, 'events' => SSH2_POLLIN | SSH2_POLLEXT]];
    $before = $ticks;
    var_dump(ssh2_poll($desc, 5));
    var_dump(($desc['cmd']['revents'] & SSH2_POLLEXT) !== 0);
    var_dump($ticks - $before > 5);
    $done = true;
    fclose($channel);

    // A quiet command until the timeout
    $channel = ssh2_exec($session, 'sleep 3');
    $desc = [['resource' => $channel, 'events' => SSH2_POLLIN]];
    $start = microtime(true);
    var_dump(ssh2_poll($desc, 1));
    var_dump($desc[0]['revents']);
    var_dump(microtime(true) - $start >= 0.9);
    fclose($channel);

    // Cancelled by another coroutine
    $channel = ssh2_exec($session, 'sleep 3');
    $cid = Co::getCid();
    go(function () use ($cid): void {
        Co::sleep(0.2);
        Co::cancel($cid);
    });
    $desc = [['resource' => $channel, 'events' => SSH2_POLLIN]];
    var_dump(ssh2_poll($desc, 5));
    fclose($channel);

    // No descriptors to wait on
    $desc = [];
    $start = microtime(true);
    var_dump(ssh2_poll($desc, 1));
    var_dump(microtime(true) - $start >= 0.9);

    // A command that exits
    $channel = ssh2_exec($session, 'sleep 0.2');
    $desc = [['resource' => $channel, 'events' => SSH2_POLLIN]];
    var_dump(ssh2_poll($desc, 5));
    var_dump(($desc[0]['revents'] & SSH2_POLL_CHANNEL_CLOSED) !== 0);
    fclose($channel);

    // Channels from two sessions
    $other = $connect();
    $channel = ssh2_exec($session, 'sleep 1');
    $otherChannel = ssh2_exec($other, 'sleep 1');
    $desc = [
        ['resource' => $channel, 'events' => SSH2_POLLIN],
        ['resource' => $otherChannel, 'events' => SSH2_POLLIN],
    ];
    var_dump(ssh2_poll($desc, 1));
    var_dump(isset($desc[0]['revents']));
    fclose($channel);
    fclose($otherChannel);

    ssh2_disconnect($other);
    ssh2_disconnect($session);
});
?>
--EXPECTF--
int(1)
int(0)
bool(true)
int(1)
bool(true)
bool(true)
int(0)
int(0)
bool(true)
int(-1)
int(0)
bool(true)
int(1)
bool(true)

Warning: ssh2_poll(): Cannot poll resources from more than one session in %s on line %d
int(-1)
bool(false)
