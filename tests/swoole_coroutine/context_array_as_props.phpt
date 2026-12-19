--TEST--
swoole_coroutine: getContext shares property and array storage and preserves explicit flags
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;

error_reporting(E_ALL);
Coroutine\run(function () {
    $ctx = Coroutine::getContext();
    Assert::same($ctx->getFlags(), ArrayObject::ARRAY_AS_PROPS);
    $ctx->foo = 1;
    Assert::same($ctx['foo'], 1);
    $ctx['foo'] = 2;
    Assert::same($ctx->foo, 2);
    Assert::true(isset($ctx->foo));
    Assert::same(count($ctx), 1);
    Assert::same($ctx->getArrayCopy(), ['foo' => 2]);
    Assert::same(iterator_to_array($ctx), ['foo' => 2]);
    unset($ctx->foo);
    Assert::false(isset($ctx['foo']));

    $ctx->setFlags(0);
    $ctx['foo'] = 3;
    Assert::false(isset($ctx->foo));
    Assert::same(Coroutine::getContext(), $ctx);
    Assert::same(Coroutine::getContext()->getFlags(), 0);

    $parent = Coroutine::getCid();
    go(function () use ($parent, $ctx) {
        Assert::same(Coroutine::getContext($parent), $ctx);
        Assert::same($ctx->getFlags(), 0);
        $child = Coroutine::getContext();
        Assert::same($child->getFlags(), ArrayObject::ARRAY_AS_PROPS);
        Assert::false(isset($child->foo));
    });
});
?>
--EXPECT--
