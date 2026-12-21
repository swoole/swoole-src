--TEST--
ssh2_sftp: the stream wrapper reports a CLOSE that the server refuses
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_needs_refused_close();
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
    $refusedSession = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($refusedSession === false
        || !ssh2_auth_password($refusedSession, TEST_SSH2_REFUSED_CLOSE_USER, TEST_SSH2_REFUSED_CLOSE_PASS)) {
        throw new RuntimeException('Failed to connect to the refused CLOSE fixture.');
    }
    $sftp     = ssh2_sftp($session);
    $refused  = ssh2_sftp($refusedSession);
    $warnings = [];
    set_error_handler(function (int $level, string $message) use (&$warnings): bool {
        $warnings[] = $message;
        return true;
    });

    $path   = ssh2t_tempnam();
    $stream = fopen("ssh2.sftp://{$sftp}{$path}", 'x');
    fwrite($stream, 'payload');
    var_dump(fclose($stream));
    var_dump($warnings);
    ssh2_sftp_unlink($sftp, $path);

    // PHP 8.6 also returns the close failure from fclose() and file_put_contents()
    $paths  = [ssh2t_tempnam(), ssh2t_tempnam(), ssh2t_tempnam()];
    $stream = fopen("ssh2.sftp://{$refused}{$paths[0]}", 'x');
    fwrite($stream, 'payload');
    var_dump(fclose($stream) === (PHP_VERSION_ID < 80600));
    var_dump(file_put_contents("ssh2.sftp://{$refused}{$paths[1]}", 'payload') === (PHP_VERSION_ID < 80600 ? 7 : false));
    var_dump($warnings);
    restore_error_handler();

    set_error_handler(function (int $level, string $message): bool {
        throw new ErrorException($message, 0, $level);
    });
    $stream = fopen("ssh2.sftp://{$refused}{$paths[2]}", 'x');
    fwrite($stream, 'payload');
    try {
        fclose($stream);
    } catch (ErrorException $exception) {
        var_dump($exception->getMessage());
    }
    restore_error_handler();

    foreach ($paths as $path) {
        ssh2_sftp_unlink($refused, $path);
    }
});
?>
--EXPECT--
bool(true)
array(0) {
}
bool(true)
bool(true)
array(2) {
  [0]=>
  string(40) "fclose(): SFTP CLOSE rejected (status 3)"
  [1]=>
  string(51) "file_put_contents(): SFTP CLOSE rejected (status 3)"
}
string(40) "fclose(): SFTP CLOSE rejected (status 3)"
