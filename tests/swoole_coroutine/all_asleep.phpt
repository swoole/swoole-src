--TEST--
swoole_coroutine: all asleep
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Co::set([
    'enable_deadlock_check' => true,
]);

function test1()
{
    $f = function () {
        Co::yield();
    };
    $f();
}

function test2()
{
    Co::yield();
}

ob_start();
Co\run(function () {
    go(function () {
        test1();
    });
    go(function () {
        test2();
    });
    Co::sleep(0.1);
});
// Only the order of the coroutine blocks is unspecified. Keep each stack intact.
$traces = explode("\n\n", str_replace("\r\n", "\n", ob_get_clean()));
$header = array_shift($traces);
$footer = array_pop($traces);
sort($traces);
echo $header, "\n\n", implode("\n\n", $traces), "\n\n", $footer;

// Let both suspended callbacks return after checking the deadlock report.
Co\run(function () {
    Assert::true(Co::resume(2));
    Assert::true(Co::resume(3));
});
echo "DONE\n";
?>
--EXPECTF--

 =================================================================
  [FATAL ERROR]: all coroutines (count: 2) are asleep - deadlock!
 =================================================================

  [Coroutine-2]
 -----------------------------------------------------------------
#0 %sSwoole\Coroutine::yield()
#1 %s
#2 %stest1()
#3 %s

  [Coroutine-3]
 -----------------------------------------------------------------
#0 %sSwoole\Coroutine::yield()
#1 %stest2()
#2 %s

 =================================================================
DONE
