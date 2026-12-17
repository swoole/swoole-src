--TEST--
swoole_pdo_pgsql: PDO::connect() returns Pdo\Pgsql
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_pgsql.inc';
skip_if_php_version_lower_than('8.4');
try {
    pdo_pgsql_test_inc::create();
} catch (PDOException $e) {
    skip($e->getMessage());
}
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$dsn = sprintf(
    'pgsql:host=%s;port=%d;dbname=%s',
    PGSQL_HOST,
    PGSQL_PORT,
    PGSQL_DBNAME
);
$connection = PDO::connect($dsn, PGSQL_USER, PGSQL_PASSWORD, [Pdo\Pgsql::ATTR_DISABLE_PREPARES => true]);

Assert::true($connection instanceof Pdo\Pgsql);
Assert::same($connection->escapeIdentifier('a"b'), '"a""b"');
if ((int) $connection->getAttribute(PDO::ATTR_CLIENT_VERSION) >= 12) {
    Assert::greaterThan($connection->query('SELECT 1')->getAttribute(Pdo\Pgsql::ATTR_RESULT_MEMORY_SIZE), 0);
}

echo "DONE\n";
?>
--EXPECT--
DONE
