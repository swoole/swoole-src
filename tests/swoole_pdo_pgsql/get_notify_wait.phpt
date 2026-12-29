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

$disablePreparesAttr = defined('Pdo\\Pgsql::ATTR_DISABLE_PREPARES')
    ? Pdo\Pgsql::ATTR_DISABLE_PREPARES
    : PDO::PGSQL_ATTR_DISABLE_PREPARES;

$expectedBusy = defined('SOCKET_EBUSY') ? swoole_strerror(SOCKET_EBUSY) : null;
$assertBusy = static function (callable $operation) use ($expectedBusy): void {
    try {
        $operation();
        Assert::true(false, 'Competing operation unexpectedly succeeded');
    } catch (PDOException $e) {
        Assert::same($e->getCode(), 'HY000');
        if ($expectedBusy !== null) {
            Assert::contains($e->getMessage(), $expectedBusy);
        }
    }
};

$pm = new ProcessManager;
$fixtureReady = new Swoole\Atomic(0);
$pm->parentFunc = function () use ($pm, $fixtureReady, $methods, $disablePreparesAttr, $assertBusy) {
    $dsn = pgsql_test_dsn($pm->getFreePort());
    $options = [PDO::ATTR_EMULATE_PREPARES => true];

    // 1. Cooperative waits, timeout, cancellation, contention, and throwing callbacks in coroutine mode
    Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
    Co\run(function () use ($pm, $fixtureReady, $dsn, $options, $methods, $disablePreparesAttr, $assertBusy) {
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

            // Prepare a native statement so we can also test competing PQexecPrepared while waiting
            $prepared = $pdo->prepare('SELECT 1', [PDO::ATTR_EMULATE_PREPARES => false]);
            Assert::true($prepared->execute());
            Assert::eq($prepared->fetchColumn(), 1);

            // Competing notify and query paths fail with recoverable HY000 without touching the wire
            $firstResult = null;
            $firstCid = go(function () use ($pdo, $method, &$firstResult) {
                $firstResult = $pdo->$method(PDO::FETCH_ASSOC, 1000);
            });
            $assertBusy(static fn () => $pdo->query('SELECT 1'));
            $assertBusy(static function () use ($pdo) {
                $stmt = $pdo->prepare('SELECT 1', [PDO::ATTR_EMULATE_PREPARES => false]);
                $stmt->execute();
            });
            $assertBusy(static fn () => $prepared->execute());
            $assertBusy(static function () use ($pdo, $disablePreparesAttr) {
                $stmt = $pdo->prepare('SELECT 1', [
                    PDO::ATTR_EMULATE_PREPARES => false,
                    $disablePreparesAttr => true,
                ]);
                $stmt->execute();
            });
            if (PHP_VERSION_ID >= 80500) {
                $assertBusy(static function () use ($pdo) {
                    $stmt = $pdo->prepare('SELECT 1', [
                        PDO::ATTR_EMULATE_PREPARES => true,
                        PDO::ATTR_PREFETCH => 0,
                    ]);
                    $stmt->execute();
                });
            }
            $assertBusy(static fn () => $pdo->$method(PDO::FETCH_ASSOC, 0));
            $pm->wakeup();
            Co::join([$firstCid]);
            Assert::same($firstResult, [
                'message' => 'chan_after_busy',
                'pid' => 4322,
                'payload' => 'ok',
            ]);

            // Fresh empty poll clears stale busy error state and subsequent queries still succeed
            Assert::same($pdo->errorCode(), 'HY000');
            Assert::false($pdo->$method(PDO::FETCH_ASSOC, 0));
            Assert::same($pdo->errorCode(), '00000');
            Assert::same($pdo->errorInfo(), ['00000', null, null]);
            Assert::eq($pdo->query('SELECT 1')->fetchColumn(), 1);
            unset($prepared);

            // Destroying native prepared statements (and a declared scroll cursor) during a wait defers cleanup until the next command
            foreach (['notify', 'timeout', 'cancel'] as $outcome) {
                $deferredStmt = $pdo->prepare('SELECT 1', [PDO::ATTR_EMULATE_PREPARES => false]);
                Assert::true($deferredStmt->execute());
                Assert::eq($deferredStmt->fetchColumn(), 1);

                $deferredCursor = null;
                if ($outcome === 'notify') {
                    $deferredCursor = $pdo->prepare('SELECT 1', [
                        PDO::ATTR_CURSOR => PDO::CURSOR_SCROLL,
                        PDO::ATTR_EMULATE_PREPARES => true,
                    ]);
                    Assert::true($deferredCursor->execute());
                    Assert::eq($deferredCursor->fetchColumn(), 1);
                }

                $waitResult = null;
                $waitCanceled = false;
                $waitTimeout = $outcome === 'timeout' ? 150 : ($outcome === 'cancel' ? 5000 : 1000);
                $waitCid = go(function () use ($pdo, $method, $waitTimeout, &$waitResult, &$waitCanceled) {
                    $waitResult = $pdo->$method(PDO::FETCH_ASSOC, $waitTimeout);
                    $waitCanceled = Co::isCanceled();
                });

                unset($deferredStmt, $deferredCursor);
                $pm->wakeup();

                if ($outcome === 'cancel') {
                    Assert::true($fixtureReady->wait(5));
                    Assert::true(Co::cancel($waitCid));
                    Assert::true($waitCanceled);
                    Assert::false($waitResult);
                } else {
                    Co::join([$waitCid]);
                    if ($outcome === 'notify') {
                        Assert::same($waitResult, [
                            'message' => 'chan_deferred',
                            'pid' => 4326,
                            'payload' => 'cleaned',
                        ]);
                    } else {
                        Assert::false($waitResult);
                        Assert::false($pdo->$method(PDO::FETCH_ASSOC, 0));
                        $pm->wakeup();
                        Assert::true($fixtureReady->wait(5));
                    }
                }

                Assert::eq($pdo->query('SELECT 1')->fetchColumn(), 1);
            }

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

    // 2. Mixed-context contention and persistent reuse: waiter started with go(), competing calls and persistent checkout from main context before Event::wait()
    Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
    foreach ($methods as $method) {
        $persistentDsn = $dsn . ";application_name=notify_p1_{$method}";
        $persistentOptions = [PDO::ATTR_PERSISTENT => true, PDO::ATTR_EMULATE_PREPARES => true];
        $pdo = $method === 'getNotify'
            ? new Pdo\Pgsql($persistentDsn, 'user', 'pass', $persistentOptions)
            : new PDO($persistentDsn, 'user', 'pass', $persistentOptions);
        $firstResult = null;
        go(function () use ($pdo, $method, &$firstResult) {
            $firstResult = $pdo->$method(PDO::FETCH_ASSOC, 400);
        });
        $assertBusy(static fn () => $pdo->$method(PDO::FETCH_ASSOC, 200));
        $assertBusy(static fn () => $pdo->query('SELECT 1'));
        $pm->wakeup();
        Assert::true($fixtureReady->wait(5));
        $reused = $method === 'getNotify'
            ? new Pdo\Pgsql($persistentDsn, 'user', 'pass', $persistentOptions)
            : new PDO($persistentDsn, 'user', 'pass', $persistentOptions);
        $assertBusy(static fn () => $reused->$method(PDO::FETCH_ASSOC, 200));
        $assertBusy(static fn () => $reused->query('SELECT 1'));
        Swoole\Event::wait();
        Assert::same($firstResult, [
            'message' => 'chan_mixed_context',
            'pid' => 4325,
            'payload' => 'main',
        ]);
        Assert::false($pdo->$method(PDO::FETCH_ASSOC, 0));
        Assert::false($reused->$method(PDO::FETCH_ASSOC, 0));
        unset($reused, $pdo);
    }

    // 3. Hook-disabled coroutine mode and outside-coroutine mode still work on idle connections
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
$pm->childFunc = function () use ($pm, $fixtureReady, $methods) {
    $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
    $pm->wakeup();
    $ready = pgsql_test_packet('Z', 'I');
    $notice = pgsql_test_packet('N', "SNOTICE\0C00000\0Mnotice msg\0\0");
    $splitNotify = pgsql_test_packet('A', pack('N', 4321) . "chan_split\0hello_split\0");
    $busyNotify = pgsql_test_packet('A', pack('N', 4322) . "chan_after_busy\0ok\0");
    $afterThrow = pgsql_test_packet('A', pack('N', 4323) . "chan_after_throw\0preserved\0");
    $blockingNotify = pgsql_test_packet('A', pack('N', 4324) . "chan_blocking\0sync\0");
    $mixedNotify = pgsql_test_packet('A', pack('N', 4325) . "chan_mixed_context\0main\0");
    $deferredNotify = pgsql_test_packet('A', pack('N', 4326) . "chan_deferred\0cleaned\0");
    $emptyCursorResult = pgsql_test_packet('T', pack('n', 1) . "value\0" . pack('NnNnNn', 0, 0, 23, 4, 0xFFFFFFFF, 0))
        . pgsql_test_packet('C', "FETCH 0\0");

    $clients = [];
    foreach ($methods as $method) {
        $client = pgsql_test_accept($server);
        $clients[] = $client;

        // 1. Notice + split notification after delay
        usleep(120000);
        fwrite($client, $notice . substr($splitNotify, 0, 5));
        usleep(80000);
        fwrite($client, substr($splitNotify, 5));

        // 2. Timeout + cancellation, then client runs SELECT 1 to synchronize
        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, pgsql_test_result() . $ready);

        // 3. Prepare and execute native statement before contention test
        Assert::same(pgsql_test_read_message($client)[0], 'P');
        Assert::same(pgsql_test_read_message($client)[0], 'S');
        fwrite($client, pgsql_test_packet('1', '') . $ready);
        Assert::same(pgsql_test_read_message($client)[0], 'B');
        Assert::same(pgsql_test_read_message($client)[0], 'D');
        Assert::same(pgsql_test_read_message($client)[0], 'E');
        Assert::same(pgsql_test_read_message($client)[0], 'S');
        fwrite($client, pgsql_test_packet('2', '') . pgsql_test_result() . $ready);

        // 4. Verify zero competing bytes arrived before delivering notification to first waiter
        $pm->wait();
        $read = [$client];
        $write = $except = [];
        Assert::same(stream_select($read, $write, $except, 0, 0), 0);
        fwrite($client, $busyNotify);

        // 5. Subsequent SELECT 1 and prepared statement deallocation
        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, pgsql_test_result() . $ready);
        $closeMsg = pgsql_test_read_message($client);
        if ($closeMsg[0] === 'C') {
            Assert::same(pgsql_test_read_message($client)[0], 'S');
            fwrite($client, pgsql_test_packet('3', '') . $ready);
        } else {
            Assert::same($closeMsg[0], 'Q');
            fwrite($client, pgsql_test_packet('C', "DEALLOCATE\0") . $ready);
        }

        // 5b. Deferred prepared statement (and declared scroll cursor) cleanup across notify, timeout, and cancel
        foreach (['notify', 'timeout', 'cancel'] as $outcome) {
            $parseMsg = pgsql_test_read_message($client);
            Assert::same($parseMsg[0], 'P');
            $stmtName = explode("\0", $parseMsg[1], 2)[0];
            Assert::notEmpty($stmtName);
            Assert::same(pgsql_test_read_message($client)[0], 'S');
            fwrite($client, pgsql_test_packet('1', '') . $ready);
            Assert::same(pgsql_test_read_message($client)[0], 'B');
            Assert::same(pgsql_test_read_message($client)[0], 'D');
            Assert::same(pgsql_test_read_message($client)[0], 'E');
            Assert::same(pgsql_test_read_message($client)[0], 'S');
            fwrite($client, pgsql_test_packet('2', '') . pgsql_test_result() . $ready);

            $cursorName = null;
            if ($outcome === 'notify') {
                $declareMsg = pgsql_test_read_message($client);
                Assert::same($declareMsg[0], 'Q');
                Assert::true(preg_match('/^DECLARE (\S+) SCROLL CURSOR WITH HOLD FOR /', $declareMsg[1], $matches) === 1);
                $cursorName = $matches[1];
                fwrite($client, pgsql_test_packet('C', "DECLARE CURSOR\0") . $ready);
                Assert::same(pgsql_test_read_message($client)[0], 'Q');
                fwrite($client, $emptyCursorResult . $ready);
                Assert::same(pgsql_test_read_message($client)[0], 'Q');
                fwrite($client, pgsql_test_result() . $ready);
            }

            $pm->wait();
            $read = [$client];
            $write = $except = [];
            Assert::same(stream_select($read, $write, $except, 0, 0), 0);

            if ($outcome === 'notify') {
                fwrite($client, $deferredNotify);
            } elseif ($outcome === 'timeout') {
                $pm->wait();
                $read = [$client];
                $write = $except = [];
                Assert::same(stream_select($read, $write, $except, 0, 0), 0);
                $fixtureReady->wakeup();
            } else {
                $fixtureReady->wakeup();
            }

            $deferredClose = pgsql_test_read_message($client);
            if ($deferredClose[0] === 'C') {
                Assert::same($deferredClose[1], "S{$stmtName}\0");
                Assert::same(pgsql_test_read_message($client)[0], 'S');
                fwrite($client, pgsql_test_packet('3', '') . $ready);
            } else {
                Assert::same($deferredClose[0], 'Q');
                Assert::same($deferredClose[1], "DEALLOCATE {$stmtName}\0");
                fwrite($client, pgsql_test_packet('C', "DEALLOCATE\0") . $ready);
            }

            if ($cursorName !== null) {
                $cursorClose = pgsql_test_read_message($client);
                Assert::same($cursorClose[0], 'Q');
                Assert::same($cursorClose[1], "CLOSE {$cursorName}\0");
                fwrite($client, pgsql_test_packet('C', "CLOSE CURSOR\0") . $ready);
            }

            $followUp = pgsql_test_read_message($client);
            Assert::same($followUp[0], 'Q');
            Assert::same($followUp[1], "SELECT 1\0");
            fwrite($client, pgsql_test_result() . $ready);
        }

        // 6. Throwing notice callback + notification in the same write
        if ($method === 'getNotify') {
            $pm->wait();
            fwrite($client, $notice . $afterThrow);
        }

        // 7. Poisoned connection: accept and read query, never reply
        $poisonedClient = pgsql_test_accept($server);
        $clients[] = $poisonedClient;
        Assert::same(pgsql_test_read_message($poisonedClient)[0], 'Q');
    }

    // 8. Mixed-context connections: verify zero competing bytes and deliver notify before persistent reuse
    foreach ($methods as $method) {
        $client = pgsql_test_accept($server);
        $clients[] = $client;
        $pm->wait();
        $read = [$client];
        $write = $except = [];
        Assert::same(stream_select($read, $write, $except, 0, 0), 0);
        Assert::same(fwrite($client, $mixedNotify), strlen($mixedNotify));
        fflush($client);
        $fixtureReady->wakeup();
    }

    // 9. Blocking / no-coroutine connections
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
