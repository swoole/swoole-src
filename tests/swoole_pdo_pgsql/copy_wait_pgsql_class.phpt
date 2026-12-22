--TEST--
swoole_pdo_pgsql: wait cooperatively during COPY through Pdo\Pgsql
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

foreach (['coroutine', 'hook-disabled', 'no-coroutine'] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm, $mode) {
        $test = function () use ($pm, $mode) {
            Assert::same(Swoole\Runtime::getHookFlags(), $mode === 'hook-disabled' ? 0 : SWOOLE_HOOK_PDO_PGSQL);
            Assert::same(Co::getCid() > 0, $mode !== 'no-coroutine');
            $pdo = new Pdo\Pgsql(pgsql_test_dsn($pm->getFreePort()), 'user', 'pass');
            $file = tempnam(sys_get_temp_dir(), 'swoole_pgsql_copy');
            file_put_contents($file, "1\n2\n");
            $copies = [
                fn() => Assert::true($pdo->copyFromArray(tableName: 't', rows: ['1', '2'])),
                fn() => Assert::true($pdo->copyFromFile('t', $file)),
                fn() => Assert::same($pdo->copyToArray('t'), ["1\n", "2\n"]),
                function () use ($pdo, $file) {
                    file_put_contents($file, 'stale');
                    Assert::true($pdo->copyToFile('t', $file));
                    Assert::same(file_get_contents($file), "1\n2\n");
                },
            ];
            foreach ($copies as $copy) {
                if ($mode !== 'coroutine') {
                    $copy();
                    continue;
                }
                $timerFired = false;
                Swoole\Timer::after(50, function () use (&$timerFired) {
                    $timerFired = true;
                });
                $copy();
                Assert::true($timerFired, 'COPY blocked the event loop');
            }
            unlink($file);
        };
        Swoole\Runtime::enableCoroutine($mode === 'hook-disabled' ? 0 : SWOOLE_HOOK_PDO_PGSQL);
        if ($mode === 'no-coroutine') {
            $test();
        } else {
            Swoole\Coroutine\run($test);
        }
        $pm->kill();
    };
    $pm->childFunc = function () use ($pm) {
        $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
        $pm->wakeup();
        $copyIn = pgsql_test_packet('G', pack('Cnn', 0, 1, 0));
        $copyOut = pgsql_test_packet('H', pack('Cnn', 0, 1, 0));
        $complete = pgsql_test_packet('C', "COPY 2\0");
        $ready = pgsql_test_packet('Z', 'I');
        $client = pgsql_test_accept($server);
        // copyFromArray() and copyFromFile(): CommandComplete arrives late
        for ($i = 0; $i < 2; $i++) {
            Assert::same(pgsql_test_read_message($client)[0], 'Q');
            fwrite($client, $copyIn);
            pgsql_test_read_copy_data($client);
            usleep(300000);
            fwrite($client, $complete . $ready);
        }
        // copyToArray() and copyToFile(): the second row arrives late
        for ($i = 0; $i < 2; $i++) {
            Assert::same(pgsql_test_read_message($client)[0], 'Q');
            fwrite($client, $copyOut . pgsql_test_packet('d', "1\n"));
            usleep(300000);
            fwrite($client, pgsql_test_packet('d', "2\n") . pgsql_test_packet('c', '') . $complete . $ready);
        }
        usleep(100000);
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
