--TEST--
swoole_coroutine/defer: release captured objects across batches and nested registrations
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

use Swoole\Coroutine as Co;

Co\run(static function () {
    for ($batch = 0; $batch < 3; ++$batch) {
        $refs = [];
        $order = [];
        Co::create(static function () use (&$refs, &$order) {
            for ($i = 0; $i < 1024; ++$i) {
                $value = (object) ['id' => $i];
                $refs[] = WeakReference::create($value);
                Co::defer(static function () use ($value, &$order) {
                    $order[] = $value->id;
                    if ($value->id === 512) {
                        Co::defer(static function () use (&$order) {
                            $order[] = -1;
                        });
                    }
                });
            }
        });
        Assert::same($order, array_merge(range(1023, 512), [-1], range(511, 0)));
        foreach ($refs as $ref) {
            Assert::null($ref->get());
        }
    }
});
echo "DONE\n";
?>
--EXPECT--
DONE
