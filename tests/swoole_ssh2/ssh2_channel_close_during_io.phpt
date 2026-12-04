--TEST--
SSH2 channel stream closed by another coroutine during a blocking read or write
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

Co\run(function (): void {
    $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);

    if ($session === false || !ssh2t_auth($session)) {
        throw new RuntimeException('Failed to connect to the SSH fixture.');
    }

    $channel = ssh2_exec($session, 'read line; sleep 1; echo late');
    fwrite($channel, "x\n");

    go(function () use ($channel): void {
        var_dump(fread($channel, 100));
    });

    Co::sleep(0.1);
    var_dump(fclose($channel));

    // The command never reads stdin, so the write blocks once the channel window is full.
    $channel = ssh2_exec($session, 'sleep 3');

    go(function () use ($channel): void {
        $written = fwrite($channel, str_repeat('x', 16 << 20));
        echo 'writer: ';
        var_dump($written === false || $written < 16 << 20);
    });

    Co::sleep(0.5);
    var_dump(fclose($channel));

    $channel = ssh2_exec($session, 'printf usable');
    var_dump(stream_get_contents($channel));
    fclose($channel);
    ssh2_disconnect($session);
});
?>
--EXPECT--
bool(false)
bool(true)
writer: bool(true)
bool(true)
string(6) "usable"
