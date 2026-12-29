--TEST--
swoole_pdo_pgsql: a terminal reactor registration error ends the result wait
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_linux();
skip('FFI is required to access the libpq socket', !extension_loaded('FFI'));
?>
--INI--
ffi.enable=1
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/pgsql_test_server.php';

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
    Swoole\Coroutine::set(['log_level' => SWOOLE_LOG_ERROR]);
    Swoole\Coroutine\run(function () use ($pm) {
        $libpq = FFI::cdef('
            typedef struct pg_conn PGconn;
            typedef struct pg_result PGresult;
            PGconn *swoole_pgsql_connectdb(const char *conninfo);
            PGresult *swoole_pgsql_exec(PGconn *conn, const char *query);
            int swoole_pgsql_get_copy_data(PGconn *conn, char **buffer, int async);
            void swoole_pgsql_finish(PGconn *conn);
            void PQclear(PGresult *res);
            int PQresultStatus(const PGresult *res);
            int PQsocket(const PGconn *conn);
            int PQstatus(const PGconn *conn);
        ');
        $conn = $libpq->swoole_pgsql_connectdb('host=127.0.0.1 port=' . $pm->getFreePort()
            . ' dbname=test user=user sslmode=disable gssencmode=disable');
        $fd = $libpq->PQsocket($conn);
        Assert::greaterThanEq($fd, 0);

        // Busy guard rejects a new command before sending to libpq.
        Assert::same(Swoole\Event::add($fd, function () {}), $fd);
        $start = microtime(true);
        $result = $libpq->swoole_pgsql_exec($conn, 'SELECT 1');
        Assert::true($result === null || FFI::isNull($result));
        Assert::lessThan(microtime(true) - $start, 1);
        Assert::same($libpq->PQstatus($conn), 0);
        Assert::true(Swoole\Event::del($fd));

        // Occupy the fd after entering COPY OUT so swoole_pgsql_socket_poll() hits a terminal reactor error.
        $copyResult = $libpq->swoole_pgsql_exec($conn, 'COPY t TO STDOUT');
        Assert::false($copyResult === null || FFI::isNull($copyResult));
        Assert::same($libpq->PQresultStatus($copyResult), 3);
        $libpq->PQclear($copyResult);

        Assert::same(Swoole\Event::add($fd, function () {}), $fd);
        $buffer = $libpq->new('char *');
        $start = microtime(true);
        Assert::same($libpq->swoole_pgsql_get_copy_data($conn, FFI::addr($buffer), 0), -2);
        Assert::lessThan(microtime(true) - $start, 1);
        Assert::same($libpq->PQstatus($conn), 0, 'the low-level wait must leave disposal to PDO');
        Assert::true(Swoole\Event::del($fd));
        $libpq->swoole_pgsql_finish($conn);
    });
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
    $pm->wakeup();
    $client = pgsql_test_accept($server);
    $message = pgsql_test_read_message($client);
    Assert::same($message[0], 'Q');
    Assert::same($message[1], "COPY t TO STDOUT\0");
    fwrite($client, pgsql_test_packet('H', "\x00" . pack('nn', 1, 0)));
    sleep(5);
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
