--TEST--
ssh2_sftp: rename() parses the destination URL like the source and keeps resource destinations on its SSH session
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_writes_remote();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';

Co\run(function (): void {
    $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($session === false || !ssh2t_auth($session)) {
        throw new RuntimeException('Failed to connect to the SSH fixture.');
    }
    $sftp   = ssh2_sftp($session);
    $id     = (int) $sftp;
    $path   = ssh2t_tempnam();
    $exists = fn (string $name): bool => @ssh2_sftp_stat($sftp, $name) !== false;

    file_put_contents("ssh2.sftp://{$sftp}{$path}", 'data');
    var_dump(rename("ssh2.sftp://{$sftp}{$path}", "ssh2.sftp://{$sftp}{$path}-a"));

    // '#' and '?' stay in the new name
    var_dump(rename("ssh2.sftp://{$id}{$path}-a", "ssh2.sftp://{$sftp}{$path}-b#c?d"));
    var_dump($exists("{$path}-b#c?d"), $exists("{$path}-b"));

    // So does text that looks like a resource ID
    var_dump(rename("ssh2.sftp://{$sftp}{$path}-b#c?d", "ssh2.sftp://{$id}{$path}-Resource id #1"));
    var_dump($exists("{$path}-Resource id #1"));

    // A resource destination can name the SSH session or an SFTP handle on it, but not another connection
    $sessionId = (int) $session;
    var_dump(rename("ssh2.sftp://{$id}{$path}-Resource id #1", "ssh2.sftp://{$sessionId}{$path}-e"));
    var_dump(rename("ssh2.sftp://{$sessionId}{$path}-e", "ssh2.sftp://{$id}{$path}-f"));
    $otherSession = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($otherSession === false || !ssh2t_auth($otherSession)) {
        throw new RuntimeException('Failed to connect to the SSH fixture.');
    }
    $other   = ssh2_sftp($otherSession);
    $otherId = (int) $other;
    var_dump(@rename("ssh2.sftp://{$id}{$path}-f", "ssh2.sftp://{$otherId}{$path}-g"));
    var_dump($exists("{$path}-f"), $exists("{$path}-g"));

    ssh2_sftp_unlink($sftp, "{$path}-f");
});
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(false)
bool(true)
bool(true)
bool(true)
bool(true)
bool(false)
bool(true)
bool(false)
