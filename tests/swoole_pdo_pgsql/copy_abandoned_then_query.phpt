--TEST--
swoole_pdo_pgsql: the next command ends a COPY that failed half way, like PQexec()
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';

Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_ALL);

Co\run(function () {
    $pdo = pdo_pgsql_test_inc::create();
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
    $pdo->exec('CREATE TEMPORARY TABLE copy_abandoned (v text)');

    // The second row cannot be converted, so the COPY is left open by the driver.
    try {
        @$pdo->pgsqlCopyFromArray('copy_abandoned', ['kept?', new stdClass()]);
    } catch (Error $e) {
        echo $e->getMessage(), PHP_EOL;
    }

    // Without the hook PQexec() terminates that COPY before sending the next command.
    var_dump($pdo->query('SELECT 1')->fetchColumn());
    // The abandoned COPY was aborted, not committed.
    var_dump($pdo->query('SELECT count(*) FROM copy_abandoned')->fetchColumn());

    var_dump(@$pdo->pgsqlCopyFromArray('copy_abandoned', ['a', 'b']));
    var_dump($pdo->query('SELECT count(*) FROM copy_abandoned')->fetchColumn());

    $stmt = $pdo->prepare('SELECT v FROM copy_abandoned ORDER BY v LIMIT ?');
    $stmt->execute([1]);
    var_dump($stmt->fetchColumn());
});
?>
--EXPECT--
Object of class stdClass could not be converted to string
int(1)
int(0)
bool(true)
int(2)
string(1) "a"
