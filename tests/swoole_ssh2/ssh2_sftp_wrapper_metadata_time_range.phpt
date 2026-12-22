--TEST--
ssh2_sftp: touch() checks both timestamp ranges before changing or creating a file
--SKIPIF--
<?php
require_once 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_writes_remote();
?>
--FILE--
<?php
require __DIR__ . '/ssh2_test.inc';
require __DIR__ . '/../include/Assert.php';

use SwooleTest\Assert;

Co\run(function (): void {
    $session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
    if ($session === false || !ssh2t_auth($session)) {
        throw new RuntimeException('Failed to connect to the SSH fixture.');
    }
    $sftp = ssh2_sftp($session);
    $path = ssh2t_tempnam();
    $missing = $path . '-missing';
    $url = "ssh2.sftp://{$sftp}{$path}";
    $maxTime = PHP_INT_SIZE >= 8 ? 4294967295 : PHP_INT_MAX;

    try {
        // Both representable endpoints survive a round trip.
        Assert::true(touch($url, 0, $maxTime));
        $stat = ssh2_sftp_stat($sftp, $path);
        Assert::same($stat['mtime'], 0);
        Assert::same($stat['atime'], $maxTime);
        Assert::true(touch($url, $maxTime, 0));
        $stat = ssh2_sftp_stat($sftp, $path);
        Assert::same($stat['mtime'], $maxTime);
        Assert::same($stat['atime'], 0);

        $invalid = [[-1, 0], [0, -1]];
        if (PHP_INT_SIZE >= 8) {
            $invalid[] = [4294967296, 0];
            $invalid[] = [0, 4294967296];
        }
        foreach ($invalid as [$mtime, $atime]) {
            Assert::false(touch($url, $mtime, $atime));
            $after = ssh2_sftp_stat($sftp, $path);
            Assert::same($after['mtime'], $stat['mtime']);
            Assert::same($after['atime'], $stat['atime']);
            Assert::false(touch("ssh2.sftp://{$sftp}{$missing}", $mtime, $atime));
            clearstatcache();
            Assert::false(file_exists("ssh2.sftp://{$sftp}{$missing}"));
        }
    } finally {
        @ssh2_sftp_unlink($sftp, $path);
        @ssh2_sftp_unlink($sftp, $missing);
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
