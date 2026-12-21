--TEST--
swoole_server: destroying a server releases its command pipe before startup
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
skip('FD listing is unavailable', !is_dir('/proc/self/fd') && !is_dir('/dev/fd'));
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Server;

Assert::setThrowException(true);
$fdDirectory = is_dir('/proc/self/fd') ? '/proc/self/fd' : '/dev/fd';
$baseline = count(scandir($fdDirectory));
for ($i = 0; $i < 4; $i++) {
    $server = new Server('127.0.0.1', 0, SWOOLE_PROCESS);
    Assert::true($server->addCommand('probe', SWOOLE_SERVER_COMMAND_MASTER, static fn() => '{}'));
    unset($server);
    gc_collect_cycles();
    Assert::same(count(scandir($fdDirectory)), $baseline);
}
echo "DONE\n";
?>
--EXPECT--
DONE
