--TEST--
swoole_pdo_firebird: queries yield to the event loop
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
<?php
require_once __DIR__ . '/../include/bootstrap.php';
require_once __DIR__ . '/pdo_firebird.inc';
PdoFirebirdTest::skip();
?>
--FILE--
<?php
require_once __DIR__ . '/../include/bootstrap.php';
require_once __DIR__ . '/pdo_firebird.inc';

Co::set(['hook_flags' => SWOOLE_HOOK_PDO_FIREBIRD]);
Co\run(static function (): void {
    $db = PdoFirebirdTest::create();
    $yielded = false;
    Swoole\Event::defer(static function () use (&$yielded): void {
        $yielded = true;
    });

    $iterations = 50;
    for ($i = 0; $i < $iterations; $i++) {
        $statement = $db->query('SELECT COUNT(*) FROM RDB$RELATIONS');
        $statement->fetch();
    }

    // Query completion must let the event loop run, regardless of the database's response time.
    Assert::true($yielded);
});
echo "Done\n";
?>
--EXPECTF--
Done
