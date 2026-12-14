--TEST--
swoole_server: a daemonized master removes the UNIX listener path on shutdown
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Process;
use Swoole\Server;

$path = '/tmp/swoole-server-daemon-' . getmypid() . '.sock';
[$reader, $writer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
$process = new Process(static function () use ($path, $writer) {
    $server = new Server($path, 0, SWOOLE_PROCESS, SWOOLE_SOCK_UNIX_STREAM);
    $server->set([
        'daemonize' => true,
        'worker_num' => 1,
        'reactor_num' => 1,
        'log_file' => '/dev/null',
    ]);
    $server->on('receive', static function () {});
    $server->on('workerStart', static function (Server $server) {
        $server->shutdown();
    });
    $server->on('shutdown', static function () use ($writer) {
        fwrite($writer, "shutdown\n");
    });
    $server->start();
}, false, 0);

$process->start();
fclose($writer);
Process::wait();
stream_set_timeout($reader, 10);
try {
    // EOF confirms the master has also released its descriptors after onShutdown.
    Assert::same(stream_get_contents($reader), "shutdown\n");
    Assert::true(feof($reader));
    Assert::false(file_exists($path));
} finally {
    fclose($reader);
    @unlink($path);
}
echo "DONE\n";
?>
--EXPECT--
DONE
