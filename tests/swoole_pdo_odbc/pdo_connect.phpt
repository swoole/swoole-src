--TEST--
swoole_pdo_odbc: PDO::connect() returns Pdo\Odbc
--SKIPIF--
<?php
require __DIR__ . '/skipif.inc';
skip_if_php_version_lower_than('8.4');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$connection = PDO::connect(ODBC_DSN);

Assert::true($connection instanceof Pdo\Odbc);

echo "DONE\n";
?>
--EXPECT--
DONE
