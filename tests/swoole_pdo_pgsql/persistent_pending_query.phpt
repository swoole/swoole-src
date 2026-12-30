--TEST--
swoole_pdo_pgsql: persistent checkout and notification polls leave a waiting query's reply on the socket
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/pgsql_test_server.php';

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
    $dsn = pgsql_test_dsn($pm->getFreePort());
    $options = [PDO::ATTR_PERSISTENT => true, PDO::ATTR_EMULATE_PREPARES => true];
    $pdo = new PDO($dsn, 'user', 'pass', $options);
    $value = null;
    go(function () use ($pdo, &$value) {
        $value = $pdo->query('SELECT 1')->fetchColumn();
    });

    // Let the server reply only after the coroutine suspends. Keep the reactor
    // stopped until both competing reads have run in the main context.
    fclose(stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort()));
    $pm->wait();
    $alias = new PDO($dsn, 'user', 'pass', $options);
    try {
        $alias->pgsqlGetNotify(PDO::FETCH_ASSOC, 0);
        Assert::true(false, 'A competing notification poll must fail');
    } catch (PDOException $e) {
        Assert::same($e->getCode(), 'HY000');
    }
    // Starting COPY must not discard the pending query's reply either.
    Assert::throws(fn () => $alias->pgsqlCopyToArray('test'), PDOException::class);
    Assert::same($alias->errorCode(), 'HY000');
    if (class_exists(Pdo\Pgsql::class)) {
        $native = new Pdo\Pgsql($dsn, 'user', 'pass', $options);
        Assert::throws(fn () => $native->getNotify(PDO::FETCH_ASSOC, 0), PDOException::class);
    }

    Swoole\Event::wait();
    Assert::eq($value, 1);
    Assert::false($alias->pgsqlGetNotify(PDO::FETCH_ASSOC, 0));
    Assert::same($alias->errorInfo(), ['00000', null, null]);
    Assert::eq($alias->query('SELECT 1')->fetchColumn(), 1);
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
    $pm->wakeup();
    $client = pgsql_test_accept($server);
    $reply = pgsql_test_result() . pgsql_test_packet('Z', 'I');
    Assert::same(pgsql_test_read_message($client)[0], 'Q');
    // A second connection signals that the query coroutine has yielded.
    fclose(stream_socket_accept($server, 3));
    fwrite($client, $reply);
    $pm->wakeup();
    // The same connection must still accept another query.
    Assert::same(pgsql_test_read_message($client)[0], 'Q');
    fwrite($client, $reply);
    pgsql_test_read_message($client);
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
