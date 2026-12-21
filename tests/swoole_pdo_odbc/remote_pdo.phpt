--TEST--
swoole_pdo_odbc: RemotePDO preserves binding, driver classes and per-connection hook state
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
skip_if_extension_not_exist('pdo_odbc');
try {
    new PDO('odbc:Driver=SQLite3;Database=:memory:');
} catch (PDOException $e) {
    skip('SQLite3 ODBC driver required');
}
?>
--FILE--
<?php
use Swoole\Database\RemotePDOStatement;

require __DIR__ . '/../include/bootstrap.php';
class CustomPDO extends PDO {}

$dsn = 'odbc:Driver=SQLite3;Database=:memory:';
Swoole\Runtime::setHookFlags(SWOOLE_HOOK_PDO_ODBC);
$local = new PDO($dsn);
Co\run(function () use ($dsn, $local) {
    Assert::same(get_class($local->prepare('SELECT 1')), PDOStatement::class);
    $custom = new CustomPDO($dsn);
    Assert::same(get_class($custom->prepare('SELECT 1')), PDOStatement::class);
    $db = new PDO($dsn);
    $driver = $db->getAttribute(...);
    Assert::same($driver(PDO::ATTR_DRIVER_NAME), 'odbc');
    $stmt = $db->prepare('SELECT ?');
    Assert::true($stmt instanceof RemotePDOStatement);
    $value = 1;
    $stmt->bindParam(1, $value, PDO::PARAM_INT);
    foreach ([1, 2] as $expected) {
        $value = $expected;
        $stmt->execute();
        Assert::same((int) $stmt->fetchColumn(), $expected);
        $stmt->closeCursor();
    }

    if (PHP_VERSION_ID >= 80400) {
        $other = PDO::connect($dsn);
        Assert::true($other instanceof Pdo\Odbc);
        Assert::true($other->query('SELECT 1') instanceof RemotePDOStatement);
    }

    Swoole\Runtime::setHookFlags(0);
    Assert::true($db->query('SELECT 1') instanceof RemotePDOStatement);
    Assert::same(get_class((new PDO($dsn))->prepare('SELECT 1')), PDOStatement::class);
});
echo "DONE\n";
?>
--EXPECT--
DONE
