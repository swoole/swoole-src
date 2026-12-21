--TEST--
SSH2 publickey init waits for the server and returns promptly when the subsystem is refused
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
    ssh2_set_timeout($session, 5);

    // OpenSSH has no publickey subsystem, so the server refuses the request.
    $start = microtime(true);
    var_dump(@ssh2_publickey_init($session), microtime(true) - $start < 2);
    var_dump(str_contains(error_get_last()['message'], 'Would block'));
});
?>
--EXPECT--
bool(false)
bool(true)
bool(false)
