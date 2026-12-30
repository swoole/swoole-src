--TEST--
swoole_pdo_pgsql: COPY output and completion yield while waiting for fragmented replies
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/pgsql_test_server.php';

foreach (['array', 'file', 'error', 'error-file'] as $mode) {
    $ticks = new Swoole\Atomic();
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm, $mode, $ticks) {
        Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
        Co\run(function () use ($pm, $mode, $ticks) {
            $pdo = new PDO(pgsql_test_dsn($pm->getFreePort()), 'user', 'pass', [PDO::ATTR_EMULATE_PREPARES => true]);
            $file = tempnam(sys_get_temp_dir(), 'swoole-copy-');
            $timer = Swoole\Timer::tick(20, function () use ($ticks) {
                $ticks->add();
            });
            try {
                if ($mode === 'file') {
                    Assert::true($pdo->pgsqlCopyToFile('test', $file));
                    Assert::same(file_get_contents($file), "1\tswoole\n");
                } elseif ($mode === 'array') {
                    Assert::same($pdo->pgsqlCopyToArray('test'), ["1\tswoole\n"]);
                } elseif ($mode === 'error-file') {
                    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
                    Assert::false($pdo->pgsqlCopyToFile('test', $file));
                    Assert::same($pdo->errorCode(), '23514');
                    Assert::contains($pdo->errorInfo()[2], 'COPY rejected');
                } else {
                    try {
                        $pdo->pgsqlCopyToArray('test');
                        Assert::true(false, 'COPY completion error was ignored');
                    } catch (PDOException $e) {
                        Assert::same($e->getCode(), '23514');
                        Assert::contains($e->getMessage(), 'COPY rejected');
                        Assert::contains($e->errorInfo[2], 'COPY rejected');
                    }
                }
                Assert::greaterThan($ticks->get(), 10, 'COPY blocked the event loop');
                Assert::eq($pdo->query('SELECT 1')->fetchColumn(), 1);
            } finally {
                Swoole\Timer::clear($timer);
                unlink($file);
            }
        });
        $pm->kill();
    };
    $pm->childFunc = function () use ($pm, $mode, $ticks) {
        $wait = function () use ($ticks) {
            $before = $ticks->get();
            usleep(150000);
            Assert::greaterThan($ticks->get(), $before, 'COPY wait blocked the event loop');
        };
        $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
        $pm->wakeup();
        $client = pgsql_test_accept($server);
        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, pgsql_test_packet('H', pack('Cnn', 0, 2, 0) . pack('n', 0)));
        $wait();
        $row = pgsql_test_packet('d', "1\tswoole\n");
        fwrite($client, substr($row, 0, 7));
        $wait();
        fwrite($client, substr($row, 7) . pgsql_test_packet('c', ''));
        // The final command result and ReadyForQuery can arrive separately from CopyDone.
        $wait();
        $result = in_array($mode, ['error', 'error-file'], true)
            ? pgsql_test_packet('E', "SERROR\0C23514\0MCOPY rejected\0\0")
            : pgsql_test_packet('C', "COPY 1\0");
        fwrite($client, $result);
        $wait();
        fwrite($client, pgsql_test_packet('Z', 'I'));
        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, pgsql_test_result() . pgsql_test_packet('Z', 'I'));
        usleep(100000);
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
