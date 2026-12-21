--TEST--
swoole_function: MIME suffixes are case-insensitive across registry operations
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use SwooleTest\Assert;

$size = count(swoole_mime_type_list());
Assert::true(swoole_mime_type_add('SWTEST', 'application/x-MyType'));
Assert::true(swoole_mime_type_exists('file.swtest'));
Assert::false(swoole_mime_type_add('swtest', 'application/ignored'));
Assert::same(swoole_mime_type_get('file.SwTest'), 'application/x-MyType');

swoole_mime_type_set('SwTest', 'application/updated');
Assert::same(swoole_mime_type_get('file.SWTEST'), 'application/updated');
$types = swoole_mime_type_list();
Assert::same(count($types), $size + 1);
Assert::true(in_array('application/updated', $types, true));
Assert::false(in_array('application/x-MyType', $types, true));

Assert::true(swoole_mime_type_delete('swTest'));
Assert::false(swoole_mime_type_delete('SWTEST'));
Assert::false(swoole_mime_type_exists('file.swtest'));
Assert::same(swoole_mime_type_get('file.SWTEST'), 'application/octet-stream');
Assert::same(count(swoole_mime_type_list()), $size);
echo "DONE\n";
?>
--EXPECT--
DONE
