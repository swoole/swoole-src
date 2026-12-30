--TEST--
swoole_pdo_pgsql: preserve distinct COPY and statement errors on a reusable persistent connection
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
    Swoole\Coroutine\run(function () use ($pm) {
        $dsn = pgsql_test_dsn($pm->getFreePort());
        $options = [
            PDO::ATTR_PERSISTENT => true,
            PDO::ATTR_EMULATE_PREPARES => true,
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        ];
        $pdo = new PDO($dsn, 'user', 'pass', $options);
        try {
            $pdo->pgsqlCopyFromArray('test', ['1', '1']);
            Assert::true(false, 'expected a duplicate key error');
        } catch (PDOException $e) {
            Assert::same($e->getCode(), '23505');
            Assert::contains($e->errorInfo[2], 'duplicate key');
        }
        $stmt = $pdo->prepare('SELECT 1 / 0');
        try {
            $stmt->execute();
            Assert::true(false, 'expected a server error');
        } catch (PDOException $e) {
            Assert::same($e->getCode(), '22012');
            Assert::same($stmt->errorCode(), '22012');
            Assert::contains($e->getMessage(), 'division by zero');
        }
        $alias = new PDO($dsn, 'user', 'pass', $options);
        Assert::eq($alias->query('SELECT 1')->fetchColumn(), 1);
    });
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
    $pm->wakeup();
    $client = pgsql_test_accept($server);
    Assert::same(pgsql_test_read_message($client)[0], 'Q');
    $ready = pgsql_test_packet('Z', 'I');
    fwrite($client, pgsql_test_packet('G', pack('Cnn', 0, 1, 0)));
    pgsql_test_read_copy_data($client);
    fwrite($client, pgsql_test_packet('E', "SERROR\0C23505\0Mduplicate key\0\0") . $ready);
    Assert::same(pgsql_test_read_message($client)[0], 'Q');
    fwrite($client, pgsql_test_packet('E', "SERROR\0C22012\0Mdivision by zero\0\0") . $ready);
    // The second checkout must use the same socket.
    Assert::same(pgsql_test_read_message($client)[0], 'Q');
    fwrite($client, pgsql_test_result() . $ready);
    usleep(100000);
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
