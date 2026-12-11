--TEST--
swoole_server: ExitException retains server exit status without leaking references
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_class_not_exist(Swoole\Server::class);
?>
--FILE--
<?php
function serverStatusRefcount(mixed &$value): int
{
    ob_start();
    debug_zval_dump($value);
    $dump = ob_get_clean();
    if (!preg_match('/refcount\((\d+)\)/', $dump, $matches)) {
        throw new RuntimeException('Expected a refcounted status');
    }
    return (int) $matches[1];
}

$server = new Swoole\Server('127.0.0.1', 0, SWOOLE_BASE);
$server->set(['worker_num' => 1, 'enable_coroutine' => false, 'log_file' => '/dev/null']);
$server->on('receive', static function () {});
$server->on('workerStart', function (Swoole\Server $server) {
    try {
        $status = str_repeat('server-exit-', 64) . getmypid();
        $before = serverStatusRefcount($status);
        for ($i = 0; $i < 100; $i++) {
            try {
                exit($status);
            } catch (Swoole\ExitException $exception) {
                if ($exception->getStatus() !== $status
                    || $exception->getFlags() !== SWOOLE_EXIT_IN_SERVER) {
                    throw new RuntimeException('Server exit lost its status or flags');
                }
                unset($exception);
            }
        }
        if (serverStatusRefcount($status) !== $before) {
            throw new RuntimeException('Server exit status leaked references');
        }
        echo "DONE\n";
    } catch (Throwable $failure) {
        echo $failure->getMessage(), "\n";
    } finally {
        $server->shutdown();
    }
});
$server->start();
?>
--EXPECT--
DONE
