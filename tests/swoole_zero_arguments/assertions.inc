<?php

namespace SwooleTest;

require_once __DIR__ . '/../include/Assert.php';

function assertRejectsExtraArgument(callable $call, string $name): void
{
    try {
        $call(1);
    } catch (\ArgumentCountError $error) {
        // An argument error from a nested call must not satisfy this assertion.
        $frame = $error->getTrace()[0];
        $source = isset($frame['class']) ? $frame['class'] . '::' . $frame['function'] : $frame['function'];
        Assert::same($source, $name, "Expected $name to reject the argument, got " . $error->getMessage());
        return;
    }

    throw new \RuntimeException("$name accepted an extra argument");
}

function rejectExtraArguments($target, array $methods): void
{
    $class = is_object($target) ? get_class($target) : $target;
    foreach ($methods as $method) {
        assertRejectsExtraArgument([$target, $method], "{$class}::{$method}");
    }
}

function checkEmptyDestructor(object $object): void
{
    Assert::null($object->__destruct());
    Assert::null($object->__destruct(1));
}
