--TEST--
ssh2_sftp: the create_mode context option sets the permissions of a new file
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
    $sftp = ssh2_sftp($session);

    $create = function (string $path, ?int $createMode) use ($sftp): int {
        $options = $createMode === null ? [] : ['ssh2' => ['create_mode' => $createMode]];
        file_put_contents("ssh2.sftp://{$sftp}{$path}", 'payload', 0, stream_context_create($options));
        return ssh2_sftp_stat($sftp, $path)['mode'] & 07777;
    };

    // The server's umask still applies, so learn it from a file created with every permission bit
    $paths = [ssh2t_tempnam(), ssh2t_tempnam(), ssh2t_tempnam(), ssh2t_tempnam()];
    $mask  = 0777 & ~$create($paths[0], 0777);
    var_dump($create($paths[1], null) === (0644 & ~$mask));
    var_dump($create($paths[2], 0600) === (0600 & ~$mask));
    var_dump($create($paths[3], 0000));

    // A file that already exists keeps its permissions
    ssh2_sftp_chmod($sftp, $paths[2], 0600);
    var_dump($create($paths[2], 0000) === 0600);

    set_error_handler(function (int $level, string $message): bool {
        echo $message, "\n";
        return true;
    });
    $path = ssh2t_tempnam();
    foreach (['0600', -1, 010000] as $createMode) {
        $context = stream_context_create(['ssh2' => ['create_mode' => $createMode]]);
        var_dump(fopen("ssh2.sftp://{$sftp}{$path}", 'x', false, $context));
    }
    restore_error_handler();
    var_dump(file_exists("ssh2.sftp://{$sftp}{$path}"));

    // Opening an existing file without creating it ignores the option
    $context = stream_context_create(['ssh2' => ['create_mode' => 'ignored']]);
    var_dump(file_get_contents("ssh2.sftp://{$sftp}{$paths[2]}", false, $context));

    foreach ($paths as $path) {
        ssh2_sftp_unlink($sftp, $path);
    }
});
?>
--EXPECTF--
bool(true)
bool(true)
int(0)
bool(true)
fopen(): The create_mode context option must be an integer from 0 to 07777
fopen(%s): Failed to open stream: operation failed
bool(false)
fopen(): The create_mode context option must be an integer from 0 to 07777
fopen(%s): Failed to open stream: operation failed
bool(false)
fopen(): The create_mode context option must be an integer from 0 to 07777
fopen(%s): Failed to open stream: operation failed
bool(false)
bool(false)
string(7) "payload"
