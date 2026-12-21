<?php

require_once __DIR__ . '/../include/Assert.php';

use SwooleTest\Assert;

function expectParameterError(callable $call, array $args, string $expected = TypeError::class): void
{
    if (is_array($call)) {
        $method = new ReflectionMethod($call[0], $call[1]);
        $name = $method->class . '::' . $method->name;
    } else {
        $name = $call;
    }
    try {
        $call(...$args);
    } catch (TypeError $error) {
        // ArgumentCountError also extends TypeError. Require the exact error from this entry point.
        Assert::same(get_class($error), $expected, $error->getMessage());
        Assert::true(str_starts_with($error->getMessage(), $name . '()'), $error->getMessage());
        return;
    }
    throw new RuntimeException("$name accepted invalid arguments");
}

function rejectTypes($target, array $methods, array $args = [[]]): void
{
    foreach ($methods as $method) {
        expectParameterError([$target, $method], $args);
    }
}
