--TEST--
ssh2_sftp: the a and c fopen modes create files and write as PHP documents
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
    $sftp  = ssh2_sftp($session);
    $paths = [ssh2t_tempnam(), ssh2t_tempnam(), ssh2t_tempnam()];

    // Writes through an append handle land at the end when written, not where the file ended at open
    $url = "ssh2.sftp://{$sftp}{$paths[0]}";
    var_dump(file_put_contents($url, 'one', FILE_APPEND));
    $stream = fopen($url, 'a');
    var_dump(file_put_contents($url, 'two', FILE_APPEND));
    var_dump(fwrite($stream, 'three'));
    fclose($stream);
    var_dump(file_get_contents($url));

    $url = "ssh2.sftp://{$sftp}{$paths[1]}";
    file_put_contents($url, 'abcdef');
    $stream = fopen($url, 'c');
    var_dump(fwrite($stream, 'XY'));
    fclose($stream);
    var_dump(file_get_contents($url));

    $url    = "ssh2.sftp://{$sftp}{$paths[2]}";
    $stream = fopen($url, 'c+');
    var_dump(fwrite($stream, 'new'));
    fclose($stream);
    var_dump(file_get_contents($url));

    foreach ($paths as $path) {
        ssh2_sftp_unlink($sftp, $path);
    }
});
?>
--EXPECT--
int(3)
int(3)
int(5)
string(11) "onetwothree"
int(2)
string(6) "XYcdef"
int(3)
string(3) "new"
