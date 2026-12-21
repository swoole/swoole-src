--TEST--
swoole_runtime: lazy library loading preserves the caller's scope and ordinary eval semantics
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--INI--
swoole.enable_library=0
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use SwooleTest\Assert;

class LibraryLoader
{
    private int $value = 42;

    public function load(): void
    {
        $sentinel = new stdClass();
        $before = get_defined_vars();
        $ran = false;
        $cid = Coroutine::create(function () use (&$ran) {
            Assert::true(function_exists('Swoole\Coroutine\run'));
            Assert::true(class_exists('Swoole\Coroutine\WaitGroup'));
            $ran = true;
        });
        Assert::greaterThan($cid, 0);
        Assert::true($ran);
        Assert::same($sentinel, $before['sentinel']);
        Assert::same(eval('return $this->value;'), 42);
        try {
            eval('throw new RuntimeException("ordinary eval");');
            Assert::true(false);
        } catch (RuntimeException $exception) {
            Assert::same($exception->getMessage(), 'ordinary eval');
        }
    }
}

Assert::false(function_exists('Swoole\Coroutine\run'));
(new LibraryLoader())->load();
Swoole\Event::wait();
echo "DONE\n";
?>
--EXPECT--
DONE
