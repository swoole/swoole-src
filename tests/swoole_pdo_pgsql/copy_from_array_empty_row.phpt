--TEST--
swoole_pdo_pgsql: COPY skips empty strings but preserves newline-only rows
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

function check_empty_rows(PDO $pdo, string $method): void
{
    $pdo->exec('CREATE TEMPORARY TABLE copy_empty_row (v text)');
    $select = 'SELECT v FROM copy_empty_row ORDER BY v';

    Assert::true($pdo->$method('copy_empty_row', ['']));
    Assert::same($pdo->query($select)->fetchAll(PDO::FETCH_COLUMN), []);

    Assert::true($pdo->$method('copy_empty_row', ['', 'a', '', '', 'b', '']));
    Assert::same($pdo->query($select)->fetchAll(PDO::FETCH_COLUMN), ['a', 'b']);

    // A newline terminates a real row containing one empty text field.
    Assert::true($pdo->$method('copy_empty_row', ["\n"]));
    Assert::same($pdo->query($select)->fetchAll(PDO::FETCH_COLUMN), ['', 'a', 'b']);
}

function test_copy_from_array(): void
{
    $dsn = sprintf('pgsql:host=%s;port=%d;dbname=%s', PGSQL_HOST, PGSQL_PORT, PGSQL_DBNAME);
    check_empty_rows(new PDO($dsn, PGSQL_USER, PGSQL_PASSWORD), 'pgsqlCopyFromArray');
    if (class_exists(Pdo\Pgsql::class)) {
        check_empty_rows(new Pdo\Pgsql($dsn, PGSQL_USER, PGSQL_PASSWORD), 'copyFromArray');
    }
}

test_copy_from_array();
Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
Co\run('test_copy_from_array');

echo "Done\n";
?>
--EXPECT--
Done
