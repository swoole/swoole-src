--TEST--
swoole_http_cookie: C++ setters preserve fluent calls, argument errors and validation messages
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

foreach (['Name', 'Value', 'Path', 'Domain', 'SameSite', 'Priority'] as $field) {
    $cookie = new Swoole\Http\Cookie;
    $method = 'with' . $field;
    $key = lcfirst($field);
    Assert::same($cookie->$method('value'), $cookie);
    Assert::same($cookie->toArray()[$key], 'value');
    try {
        $cookie->$method();
        Assert::true(false, 'missing string argument must fail');
    } catch (ArgumentCountError $error) {
        Assert::contains($error->getMessage(), "Swoole\\Http\\Cookie::$method()");
    }
    try {
        $cookie->$method([]);
        Assert::true(false, 'array argument must fail');
    } catch (TypeError $error) {
        Assert::contains($error->getMessage(), "Swoole\\Http\\Cookie::$method()");
    }
}
foreach (['Secure', 'HttpOnly', 'Partitioned'] as $field) {
    $cookie = new Swoole\Http\Cookie;
    $method = 'with' . $field;
    $key = lcfirst($field);
    Assert::same($cookie->$method(true), $cookie);
    Assert::same($cookie->toArray()[$key], true);
    Assert::same($cookie->$method(), $cookie);
    Assert::same($cookie->toArray()[$key], false);
    try {
        $cookie->$method(true, false);
        Assert::true(false, 'extra boolean argument must fail');
    } catch (ArgumentCountError $error) {
        Assert::contains($error->getMessage(), "Swoole\\Http\\Cookie::$method()");
    }
}

$characters = '",", ";", " ", "\\t", "\\r", "\\n", "\\013", or "\\014"';
foreach ([
    ['withName', 'bad=name', 'The name cannot contain "=", '],
    ['withValue', 'bad;value', 'The value cannot contain '],
    ['withPath', '/bad path', 'The path option cannot contain '],
    ['withDomain', 'bad,domain', 'The domain option cannot contain '],
] as [$method, $value, $prefix]) {
    $cookie = (new Swoole\Http\Cookie(false))->withName('valid')->withValue('value');
    $cookie->$method($value);
    $messages = [];
    set_error_handler(function ($level, $message) use (&$messages) {
        $messages[] = $message;
        return true;
    });
    try {
        Assert::false($cookie->toString());
    } finally {
        restore_error_handler();
    }
    Assert::count($messages, 1);
    Assert::contains($messages[0], $prefix . $characters);
}
echo "DONE\n";
?>
--EXPECT--
DONE
