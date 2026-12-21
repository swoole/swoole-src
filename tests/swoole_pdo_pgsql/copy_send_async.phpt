--TEST--
swoole_pdo_pgsql: COPY input yields under backpressure and while waiting for completion
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/pgsql_test_server.php';

foreach (['array', 'file'] as $mode) {
    $ticks = new Swoole\Atomic();
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm, $mode, $ticks) {
        // Also cover a connection that was created in blocking mode before entering a coroutine.
        Swoole\Runtime::enableCoroutine(0);
        $pdo = new PDO(pgsql_test_dsn($pm->getFreePort()), 'user', 'pass', [PDO::ATTR_EMULATE_PREPARES => true]);
        Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
        Co\run(function () use ($pdo, $mode, $ticks) {
            $row = str_repeat('a', 8 * 1024 * 1024) . "\n";
            $file = tempnam(sys_get_temp_dir(), 'swoole-copy-');
            file_put_contents($file, $row);
            $timer = Swoole\Timer::tick(20, function () use ($ticks) {
                $ticks->add();
            });
            try {
                $result = $mode === 'array'
                    ? $pdo->pgsqlCopyFromArray('test', [$row])
                    : $pdo->pgsqlCopyFromFile('test', $file);
                Assert::true($result);
                Assert::greaterThan($ticks->get(), 10, 'COPY blocked the event loop');
                Assert::eq($pdo->query('SELECT 1')->fetchColumn(), 1);
            } finally {
                Swoole\Timer::clear($timer);
                unlink($file);
            }
        });
        // A hooked connection must also remain usable outside a coroutine.
        Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
        Assert::eq($pdo->query('SELECT 1')->fetchColumn(), 1);
        $pm->kill();
    };
    $pm->childFunc = function () use ($pm, $mode, $ticks) {
        $wait = function () use ($ticks) {
            $before = $ticks->get();
            usleep(200000);
            Assert::greaterThan($ticks->get(), $before, 'COPY wait blocked the event loop');
        };
        $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
        $pm->wakeup();
        $client = pgsql_test_accept($server);
        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, pgsql_test_packet('G', pack('Cnn', 0, 1, 0)));
        $wait();
        if ($mode === 'array') {
            // Neither peer can finish writing until the client consumes incoming notices.
            $notice = pgsql_test_packet('N', "SNOTICE\0M" . str_repeat('n', 1024) . "\0\0");
            $notices = str_repeat($notice, 8192);
            Assert::same(fwrite($client, $notices), strlen($notices));
        }
        $bytes = 0;
        while (true) {
            [$type, $payload] = pgsql_test_read_message($client);
            if ($type === 'c') {
                break;
            }
            Assert::same($type, 'd');
            $bytes += strlen($payload);
        }
        Assert::same($bytes, 8 * 1024 * 1024 + 1);
        $wait();
        fwrite($client, pgsql_test_packet('C', "COPY 1\0"));
        $wait();
        fwrite($client, pgsql_test_packet('Z', 'I'));
        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, pgsql_test_result() . pgsql_test_packet('Z', 'I'));
        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        usleep(100000);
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
