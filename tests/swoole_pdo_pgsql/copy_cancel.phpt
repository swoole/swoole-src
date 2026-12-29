--TEST--
swoole_pdo_pgsql: cancel COPY input, output and completion without reusing persistent connections
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/pgsql_test_server.php';

foreach (['receive', 'send', 'complete-in', 'complete-out'] as $mode) {
    foreach ([false, true] as $throw) {
        $pm = new ProcessManager;
        $pm->parentFunc = function () use ($pm, $mode, $throw) {
            Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
            Co\run(function () use ($pm, $mode, $throw) {
                $dsn = pgsql_test_dsn($pm->getFreePort());
                $options = [PDO::ATTR_PERSISTENT => true, PDO::ATTR_EMULATE_PREPARES => true];
                $pdo = new PDO($dsn, 'user', 'pass', $options);
                $finished = false;
                $cid = go(function () use ($pdo, $mode, $throw, &$finished) {
                    try {
                        if ($mode === 'send' || $mode === 'complete-in') {
                            $row = $mode === 'send' ? str_repeat('a', 16 * 1024 * 1024) : 'a';
                            $pdo->pgsqlCopyFromArray('test', [$row]);
                        } else {
                            $pdo->pgsqlCopyToArray('test');
                        }
                        Assert::true(false, 'COPY returned after cancellation');
                    } catch (Throwable $e) {
                        Assert::isInstanceOf($e, $throw ? Swoole\Coroutine\CanceledException::class : PDOException::class);
                        if (!$throw) {
                            Assert::same($e->getCode(), '08006');
                        }
                        $finished = true;
                    }
                });
                Co::sleep(0.1);
                Assert::true(Co::cancel($cid, $throw));
                Assert::true($finished);
                $replacement = new PDO($dsn, 'user', 'pass', $options);
                Assert::eq($replacement->query('SELECT 1')->fetchColumn(), 1);
                try {
                    $pdo->query('SELECT 1');
                    Assert::true(false, 'the canceled connection was reused');
                } catch (PDOException $e) {
                    Assert::same($e->getCode(), '08006');
                }
            });
            $pm->kill();
        };
        $pm->childFunc = function () use ($pm, $mode) {
            $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
            $pm->wakeup();
            $client = pgsql_test_accept($server);
            Assert::same(pgsql_test_read_message($client)[0], 'Q');
            $input = $mode === 'send' || $mode === 'complete-in';
            fwrite($client, pgsql_test_packet($input ? 'G' : 'H', pack('Cnn', 0, 1, 0)));
            if ($mode === 'complete-in') {
                Assert::same(pgsql_test_read_message($client)[0], 'd');
                Assert::same(pgsql_test_read_message($client)[0], 'c');
            } elseif ($mode === 'complete-out') {
                fwrite($client, pgsql_test_packet('d', "a\n") . pgsql_test_packet('c', ''));
            } elseif ($mode === 'send') {
                // Keep the sender in its flush wait until the parent cancels it.
                usleep(300000);
            }
            // Drain queued input until cancellation closes or resets the connection.
            while (($data = fread($client, 65536)) !== false && $data !== '') {
            }
            Assert::false(stream_get_meta_data($client)['timed_out'], 'the canceled connection stayed open');
            fclose($client);
            $replacement = pgsql_test_accept($server);
            Assert::same(pgsql_test_read_message($replacement)[0], 'Q');
            fwrite($replacement, pgsql_test_result() . pgsql_test_packet('Z', 'I'));
            usleep(100000);
        };
        $pm->childFirst();
        $pm->run();
    }
}
echo "DONE\n";
?>
--EXPECT--
DONE
