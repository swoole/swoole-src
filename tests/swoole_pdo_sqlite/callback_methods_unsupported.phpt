--TEST--
swoole_pdo_sqlite: Pdo\Sqlite methods that install PHP callbacks are refused
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_sqlite.inc';
skip_if_php_version_lower_than('8.4');
skip_if_extension_not_exist('pdo_sqlite');
PdoSqliteTest::skip();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$db = new Pdo\Sqlite('sqlite::memory:');

$calls = [
    'createCollation' => ['c', fn ($a, $b) => strcmp($a, $b)],
    'createFunction' => ['f', fn ($a) => $a],
    'createAggregate' => ['g', fn () => 0, fn () => 0],
    'setAuthorizer' => [fn () => Pdo\Sqlite::OK],
];
foreach ($calls as $method => $args) {
    if (!method_exists($db, $method)) {
        continue;
    }
    // Several registrations used to write past the driver data of this driver.
    for ($i = 0; $i < 32; $i++) {
        try {
            $db->$method(...$args);
            echo "$method: accepted\n";
            break;
        } catch (Error $e) {
            Assert::contains($e->getMessage(), 'is not supported by the Swoole SQLite driver');
        }
    }
}

$db->exec("CREATE TABLE t (a); INSERT INTO t VALUES ('b'), ('a')");
var_dump($db->query('SELECT a FROM t ORDER BY a')->fetchAll(PDO::FETCH_COLUMN));
?>
--EXPECT--
array(2) {
  [0]=>
  string(1) "a"
  [1]=>
  string(1) "b"
}
