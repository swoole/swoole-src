--TEST--
swoole_coroutine: serializer reference tables are isolated across coroutine creation and resumption
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;

class InvalidSleep
{
    public function __sleep()
    {
        return 'invalid';
    }
}

function checkReferences(): void
{
    $object = new stdClass();
    $encoded = serialize([$object, $object]);
    Assert::same($encoded, 'a:2:{i:0;O:8:"stdClass":0:{}i:1;r:2;}');
    $decoded = unserialize($encoded);
    Assert::same($decoded[0], $decoded[1]);
}

set_error_handler(function (int $severity, string $message): bool {
    Assert::same($severity, E_WARNING);
    Assert::contains($message, '__sleep() should return an array');
    // Starting a child must not inherit the active serializer, even before its first yield.
    go(function () {
        checkReferences();
    });
    Coroutine::yield();
    return true;
});

Swoole\Coroutine\run(function () {
    for ($i = 0; $i < 3; ++$i) {
        $cid = go(function () {
            Assert::same(serialize(new InvalidSleep()), 'N;');
            checkReferences();
        });
        // The parent was created before the serialization started; restoring its empty state matters too.
        checkReferences();
        Assert::true(Coroutine::resume($cid));
        checkReferences();
    }
});

restore_error_handler();
checkReferences();
echo "DONE\n";
?>
--EXPECT--
DONE
