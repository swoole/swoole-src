--TEST--
swoole_pdo_pgsql: wait cooperatively in pgsqlGetNotify() and Pdo\Pgsql::getNotify()
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/pgsql_test_server.php';

$methods = ['pgsqlGetNotify'];
if (class_exists(Pdo\Pgsql::class)) {
    $methods[] = 'getNotify';
}

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm, $methods) {
    $dsn = pgsql_test_dsn($pm->getFreePort());
    $options = [PDO::ATTR_EMULATE_PREPARES => true];

    // 1. Cooperative waits, timeout, cancellation, contention, and throwing callbacks in coroutine mode
    Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
    Co\run(function () use ($pm, $dsn, $options, $methods) {
        foreach ($methods as $method) {
            $pdo = $method === 'getNotify'
                ? new Pdo\Pgsql($dsn, 'user', 'pass', $options)
                : new PDO($dsn, 'user', 'pass', $options);

            // Delayed split notification behind a notice must yield to timers and stay within one deadline
            $timerFired = false;
            Swoole\Timer::after(50, function () use (&$timerFired) {
                $timerFired = true;
            });
            $notify = $pdo->$method(PDO::FETCH_ASSOC, 1000);
            Assert::true($timerFired, "{$method} blocked the event loop while waiting for notification");
            Assert::same($notify, [
                'message' => 'chan_split',
                'pid' => 4321,
                'payload' => 'hello_split',
            ]);

            // Cooperative timeout must also yield to timers
            $timerFired = false;
            Swoole\Timer::after(50, function () use (&$timerFired) {
                $timerFired = true;
            });
            Assert::false($pdo->$method(PDO::FETCH_ASSOC, 200));
            Assert::true($timerFired, "{$method} blocked the event loop on timeout");

            // Cancellation returns false without closing the idle connection
            $canceled = false;
            $returned = null;
            $cid = go(function () use ($pdo, $method, &$canceled, &$returned) {
                $start = microtime(true);
                $returned = $pdo->$method(PDO::FETCH_ASSOC, 5000);
                Assert::lessThan(microtime(true) - $start, 1);
                $canceled = Co::isCanceled();
            });
            Assert::true(Co::cancel($cid));
            Assert::true($canceled);
            Assert::false($returned);
            Assert::eq($pdo->query('SELECT 1')->fetchColumn(), 1);

            // Concurrent timeout-0 waiter hits the pre-read guard with HY000 without breaking the first waiter
            $firstResult = null;
            $secondError = null;
            $firstCid = go(function () use ($pdo, $method, &$firstResult) {
                $firstResult = $pdo->$method(PDO::FETCH_ASSOC, 1000);
            });
            try {
                $pdo->$method(PDO::FETCH_ASSOC, 0);
                Assert::true(false, 'Concurrent waiter unexpectedly succeeded');
            } catch (PDOException $e) {
                $secondError = $e->getCode();
            }
            Assert::same($secondError, 'HY000');
            $pm->wakeup();
            Co::join([$firstCid]);
            Assert::same($firstResult, [
                'message' => 'chan_after_busy',
                'pid' => 4322,
                'payload' => 'ok',
            ]);

            if ($method === 'getNotify') {
                // Throwing notice callback followed by notification in the same write preserves the notification
                $pdo->setNoticeCallback(static function (string $message): void {
                    throw new LogicException('notice boom');
                });
                $pm->wakeup();
                Assert::throws(
                    static fn () => $pdo->$method(PDO::FETCH_ASSOC, 500),
                    LogicException::class
                );

                $pdo->setNoticeCallback(null);

                // A warning-to-exception handler on an oversized timeout must not wait or pop the queued notification
                if (PHP_INT_MAX > 2147483647) {
                    set_error_handler(static function (int $severity, string $message): bool {
                        throw new ErrorException($message, 0, $severity);
                    });
                    try {
                        Assert::throws(
                            static fn () => $pdo->$method(PDO::FETCH_ASSOC, PHP_INT_MAX),
                            ErrorException::class
                        );
                    } finally {
                        restore_error_handler();
                    }
                }

                $queued = $pdo->$method(PDO::FETCH_ASSOC, 0);
                Assert::same($queued, [
                    'message' => 'chan_after_throw',
                    'pid' => 4323,
                    'payload' => 'preserved',
                ]);
            }

            // A connection poisoned by a canceled query still reports 08006 in getNotify()
            $poisoned = $method === 'getNotify'
                ? new Pdo\Pgsql($dsn, 'user', 'pass', $options)
                : new PDO($dsn, 'user', 'pass', $options);
            $queryCanceled = false;
            $qcid = go(function () use ($poisoned, &$queryCanceled) {
                try {
                    $poisoned->query('SELECT 1');
                } catch (PDOException $e) {
                    Assert::same($e->getCode(), '08006');
                    $queryCanceled = true;
                }
            });
            Assert::true(Co::cancel($qcid));
            Assert::true($queryCanceled);
            $notifyCode = null;
            try {
                $poisoned->$method(PDO::FETCH_ASSOC, 100);
                Assert::true(false, 'Poisoned connection unexpectedly succeeded in getNotify');
            } catch (PDOException $e) {
                $notifyCode = $e->getCode();
            }
            Assert::same($notifyCode, '08006');
        }
    });

    // 2. Hook-disabled coroutine mode and outside-coroutine mode still work
    foreach (['hook-disabled', 'no-coroutine'] as $mode) {
        Swoole\Runtime::enableCoroutine($mode === 'hook-disabled' ? 0 : SWOOLE_HOOK_PDO_PGSQL);
        $runBlocking = function () use ($dsn, $options) {
            $pdo = new PDO($dsn, 'user', 'pass', $options);
            Assert::same($pdo->pgsqlGetNotify(PDO::FETCH_ASSOC, 500), [
                'message' => 'chan_blocking',
                'pid' => 4324,
                'payload' => 'sync',
            ]);
            Assert::false($pdo->pgsqlGetNotify(PDO::FETCH_ASSOC, 50));
        };
        if ($mode === 'no-coroutine') {
            $runBlocking();
        } else {
            Co\run($runBlocking);
        }
    }

    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm, $methods) {
    $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
    $pm->wakeup();
    $ready = pgsql_test_packet('Z', 'I');
    $notice = pgsql_test_packet('N', "SNOTICE\0C00000\0Mnotice msg\0\0");
    $splitNotify = pgsql_test_packet('A', pack('N', 4321) . "chan_split\0hello_split\0");
    $busyNotify = pgsql_test_packet('A', pack('N', 4322) . "chan_after_busy\0ok\0");
    $afterThrow = pgsql_test_packet('A', pack('N', 4323) . "chan_after_throw\0preserved\0");
    $blockingNotify = pgsql_test_packet('A', pack('N', 4324) . "chan_blocking\0sync\0");

    $clients = [];
    foreach ($methods as $method) {
        $client = pgsql_test_accept($server);
        $clients[] = $client;

        // 1. Notice + split notification after delay
        usleep(120000);
        fwrite($client, $notice . substr($splitNotify, 0, 5));
        usleep(80000);
        fwrite($client, substr($splitNotify, 5));

        // 2. Timeout + cancellation, then client runs SELECT 1 to synchronize before contention test
        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, pgsql_test_result() . $ready);

        // 3. Deliver notification for first waiter once parent has verified timeout-0 EBUSY
        $pm->wait();
        fwrite($client, $busyNotify);

        // 4. Throwing notice callback + notification in the same write
        if ($method === 'getNotify') {
            $pm->wait();
            fwrite($client, $notice . $afterThrow);
        }

        // 5. Poisoned connection: accept and read query, never reply
        $poisonedClient = pgsql_test_accept($server);
        $clients[] = $poisonedClient;
        Assert::same(pgsql_test_read_message($poisonedClient)[0], 'Q');
    }

    // 6. Blocking / no-coroutine connections
    for ($i = 0; $i < 2; $i++) {
        $client = pgsql_test_accept($server);
        $clients[] = $client;
        usleep(60000);
        fwrite($client, $blockingNotify);
    }

    // Keep sockets open until parent terminates the child via $pm->kill()
    sleep(30);
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
