--TEST--
SSH2 shell wrapper uses the terminal type from a URL without a trailing slash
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
    var_dump(ssh2t_auth($session));

    $shell = fopen("ssh2.shell://{$session}/xterm", 'r+');
    var_dump(is_resource($shell));

    stream_set_blocking($shell, true);
    fwrite($shell, 'echo "TERM=[$TERM]"; exit' . PHP_EOL);
    var_dump(str_contains(stream_get_contents($shell), 'TERM=[xterm]'));
    fclose($shell);
});
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
