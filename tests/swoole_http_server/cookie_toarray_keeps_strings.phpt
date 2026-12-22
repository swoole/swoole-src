--TEST--
swoole_http_cookie: toArray() must not hand the cookie's own strings to the array
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--ENV--
USE_ZEND_ALLOC=0
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Http\Cookie;

// Runtime-built strings are not interned, so a refcount error would free them.
$suffix = str_repeat('x', 8);
$cookie = new Cookie();
$cookie->withName('name_' . $suffix)
    ->withValue('value_' . $suffix)
    ->withPath('/p_' . $suffix)
    ->withDomain('d_' . $suffix . '.example.com')
    ->withSameSite('Lax')
    ->withPriority('High');

for ($i = 0; $i < 3; $i++) {
    $a = $cookie->toArray();
    Assert::same($a['name'], 'name_' . $suffix);
    Assert::same($a['domain'], 'd_' . $suffix . '.example.com');
    unset($a);
    $str = $cookie->toString();
    Assert::contains($str, 'name_' . $suffix . '=value_' . $suffix);
    Assert::contains($str, 'domain=d_' . $suffix . '.example.com');
}
$cookie->reset();
unset($cookie);
echo "DONE\n";
?>
--EXPECT--
DONE
