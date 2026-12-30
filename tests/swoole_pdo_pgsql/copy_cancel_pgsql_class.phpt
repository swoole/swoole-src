--TEST--
swoole_pdo_pgsql: cancel COPY and report server errors through Pdo\Pgsql
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
skip_if_class_not_exist('Pdo\Pgsql');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/pgsql_test_server.php';

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
    Co\run(function () use ($pm) {
        $dsn = pgsql_test_dsn($pm->getFreePort());
        $options = [PDO::ATTR_EMULATE_PREPARES => true];
        foreach (['copyFromArray', 'copyToArray'] as $method) {
            $pdo = new Pdo\Pgsql($dsn, 'user', 'pass', $options);
            $finished = false;
            $cid = go(function () use ($pdo, $method, &$finished) {
                try {
                    $method === 'copyFromArray' ? $pdo->copyFromArray('t', ['1']) : $pdo->copyToArray('t');
                    Assert::true(false, 'COPY returned after cancellation');
                } catch (PDOException $e) {
                    Assert::same($e->getCode(), '08006');
                    $finished = true;
                }
            });
            Co::sleep(0.1);
            Assert::true(Co::cancel($cid));
            Assert::true($finished);
            try {
                $pdo->query('SELECT 1');
                Assert::true(false, 'the canceled connection was reused');
            } catch (PDOException $e) {
                Assert::same($e->getCode(), '08006');
            }
        }
        $pdo = new Pdo\Pgsql($dsn, 'user', 'pass', $options);
        $file = tempnam(sys_get_temp_dir(), 'swoole_pgsql_copy');
        file_put_contents($file, "1\n");
        foreach ([fn() => $pdo->copyFromFile('t', $file), fn() => $pdo->copyToFile('t', $file)] as $copy) {
            try {
                $copy();
                Assert::true(false, 'COPY completion error was ignored');
            } catch (PDOException $e) {
                Assert::same($e->getCode(), '23514');
                Assert::contains($e->getMessage(), 'COPY rejected');
                Assert::contains($e->errorInfo[2], 'COPY rejected');
            }
            Assert::eq($pdo->query('SELECT 1')->fetchColumn(), 1);
        }
        unlink($file);
    });
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
    $pm->wakeup();
    $copyIn = pgsql_test_packet('G', pack('Cnn', 0, 1, 0));
    $copyOut = pgsql_test_packet('H', pack('Cnn', 0, 1, 0)) . pgsql_test_packet('d', "1\n") . pgsql_test_packet('c', '');
    $error = pgsql_test_packet('E', "SERROR\0C23514\0MCOPY rejected\0\0") . pgsql_test_packet('Z', 'I');
    // copyFromArray() and copyToArray(): CommandComplete never arrives
    foreach ([$copyIn, $copyOut] as $copy) {
        $client = pgsql_test_accept($server);
        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, $copy);
        if ($copy === $copyIn) {
            pgsql_test_read_copy_data($client);
        }
    }
    // copyFromFile() and copyToFile(): the server rejects the COPY at completion
    $client = pgsql_test_accept($server);
    foreach ([$copyIn, $copyOut] as $copy) {
        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, $copy);
        if ($copy === $copyIn) {
            pgsql_test_read_copy_data($client);
        }
        fwrite($client, $error);
        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, pgsql_test_result() . pgsql_test_packet('Z', 'I'));
    }
    usleep(100000);
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
