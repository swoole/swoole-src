--TEST--
swoole_runtime/file_lock: lock_sh_1
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';
define('FILE', tempnam(sys_get_temp_dir(), 'swoole-flock-'));
\Swoole\Runtime::enableCoroutine();
$startTime = microtime(true);
go(function () {
    $f = fopen(FILE, 'w+');
    $ret = flock($f, LOCK_EX);
    Assert::assert($ret);
    co::sleep(0.3);
    $ret = flock($f, LOCK_UN);
    Assert::assert($ret);
});

go(function () {
    $f = fopen(FILE, 'w+');
    $ret = flock($f, LOCK_SH);
    Assert::assert($ret);
    co::sleep(2);
    $ret = flock($f, LOCK_UN);
    Assert::assert($ret);
});

go(function () use ($startTime) {
    $f = fopen(FILE, 'w+');
    $ret = flock($f, LOCK_SH);
    Assert::assert($ret);
    Assert::assert((microtime(true) - $startTime) < 1);
    $ret = flock($f, LOCK_UN);
    Assert::assert($ret);
});
Swoole\Event::wait();
unlink(FILE);
?>
--EXPECTF--
