--TEST--
swoole_function: swoole_get_object_by_handle() rejects non-positive and out-of-range handles
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

$obj = new stdClass();
$handle = spl_object_id($obj);
Assert::same(swoole_get_object_by_handle($handle), $obj);

// Handle 0 is reserved by the engine; negative handles must not index before the bucket array.
foreach ([0, -1, -100, -100000000, PHP_INT_MIN, PHP_INT_MAX, $handle + 1000000] as $bad) {
    Assert::false(swoole_get_object_by_handle($bad));
}
echo "DONE\n";
?>
--EXPECT--
DONE
