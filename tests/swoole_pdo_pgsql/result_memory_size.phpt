--TEST--
swoole_pdo_pgsql: read Pdo\Pgsql::ATTR_RESULT_MEMORY_SIZE from Swoole-backed statements
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_php_version_lower_than('8.4');
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
skip_if_extension_not_exist('pdo_pgsql');
if (!defined('Pdo\Pgsql::ATTR_RESULT_MEMORY_SIZE')) {
    skip('Pdo\Pgsql::ATTR_RESULT_MEMORY_SIZE is not defined');
}
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/pgsql_test_server.php';

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
    Swoole\Coroutine\run(function () use ($pm) {
        $pdo = PDO::connect(pgsql_test_dsn($pm->getFreePort()), 'user', 'pass', [PDO::ATTR_EMULATE_PREPARES => true]);
        Assert::true($pdo instanceof Pdo\Pgsql);

        $timerFired = false;
        Swoole\Timer::after(50, function () use (&$timerFired) {
            $timerFired = true;
        });

        $statement = $pdo->query('SELECT 1');
        Assert::true($timerFired, 'query did not yield on Swoole coroutine pgsql driver');

        $size = $statement->getAttribute(Pdo\Pgsql::ATTR_RESULT_MEMORY_SIZE);
        Assert::true(is_int($size));
        Assert::greaterThan($size, 0);
        Assert::eq($statement->fetchColumn(), 1);
    });
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
    $pm->wakeup();
    $client = pgsql_test_accept($server);
    Assert::same(pgsql_test_read_message($client)[0], 'Q');
    fwrite($client, pgsql_test_result());
    usleep(300000);
    fwrite($client, pgsql_test_packet('Z', 'I'));
    usleep(100000);
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
