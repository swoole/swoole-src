--TEST--
swoole_pdo_oracle: prepared statements use RemotePDO
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_oracle.inc';
PdoOracleTest::skip();
?>
--FILE--
<?php
use function Swoole\Coroutine\run;
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_oracle.inc';

Co::set(['hook_flags'=> SWOOLE_HOOK_PDO_ORACLE]);
run(function() {
    $db = PdoOracleTest::create();
    Assert::true($db->prepare('SELECT 1 FROM DUAL') instanceof Swoole\Database\RemotePDOStatement);
    print "done!";
});
?>
--EXPECT--
done!
