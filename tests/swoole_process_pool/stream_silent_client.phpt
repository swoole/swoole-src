--TEST--
swoole_process_pool: a silent client does not hold the only stream worker forever
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$port = get_one_free_port();
$pool = new Swoole\Process\Pool(1, SWOOLE_IPC_SOCKET);
$pool->on('Message', function (Swoole\Process\Pool $pool, string $data) {
    echo "message: $data\n";
    $pool->shutdown();
});

$killer = new Swoole\Process(function () use ($port) {
    $silent = stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, 5);
    usleep(200000);
    $client = stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, 5);
    fwrite($client, pack('N', 5) . 'hello');
    sleep(15);
    posix_kill(posix_getppid(), SIGTERM);
});
$killer->start();

$pool->listen('127.0.0.1', $port);
$begin = microtime(true);
$pool->start();
var_dump(microtime(true) - $begin < 12);
$killer->kill($killer->pid);
?>
--EXPECT--
message: hello
bool(true)
